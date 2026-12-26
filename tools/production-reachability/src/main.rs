//! Production-root reachability gate for the release driver LLVM IR.

extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet, TryReserveError, VecDeque},
    format,
    string::String,
    vec,
    vec::Vec,
};
use artifact_identity::{ArtifactIdentity, BuildIdentity};
use core::{borrow::Borrow, fmt, ops::Deref};
use std::{env, fs, io, path::PathBuf, process::ExitCode};

mod stack;

use stack::LinkedFrames;

/// The exported driver entry point.
const DRIVER_ENTRY: &str = "DriverEntry";

/// The only production function permitted to invoke `KeBugCheckEx`.
const FATAL_BUGCHECK_ALLOWLIST: &[&str] =
    &["<ext4win::kernel::fatal::KernelWideInconsistency>::bugcheck"];

/// Publications that follow an irreversible step: a mutation joined the running transaction, or a
/// commit record became durable. Their complete reachable graphs must remain allocation-free.
const PUBLICATION_ROOTS: [&str; 2] = [
    "<ext4win::state::volume::MountedVolumeAccess>::publish_accepted",
    "<ext4win::state::volume::MountedVolumeAccess>::publish_commit",
];

/// Operation phases whose preparation scratch is exclusive within one executor turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OperationStackPhase {
    /// Mount ownership and state selection before replay preparation.
    MountDispatch,
    /// Private Fast Commit replay preparation.
    MountDeltaReplay,
    /// Preparation of the initial write-session checkpoint and mount state.
    MountMarker,
    /// Final construction of the first live session after recovery.
    MountPublication,
    /// Resolves names and publication for a rename.
    RenameResolve,
    /// Stages a resolved rename after parent-directory oplock admission.
    RenameEdit,
    /// Concrete event integration without mutation preparation.
    Event,
    /// Read-only resolution against one retained epoch.
    Resolve,
    /// Intent revalidation and publication-resource admission.
    Reserve,
    /// Commit serialization under the consumed commit grant.
    Commit,
}

impl OperationStackPhase {
    /// Identifies independently framed continuations in the emitted driver.
    fn from_display(display: &str) -> Option<Self> {
        if let Some(method) =
            display.strip_prefix("<ext4win::request::file_info::set::PreparedRenameMutation>::")
        {
            return match method.split("::").next()? {
                "prepare" => Some(Self::RenameResolve),
                "apply" => Some(Self::RenameEdit),
                _ => None,
            };
        }
        if let Some(method) = display.strip_prefix("<ext4_core::volume::mount::MountOperation>::") {
            return match method {
                "drive_step" => Some(Self::MountDispatch),
                "prepare_deltas" => Some(Self::MountDeltaReplay),
                "prepare_marker" => Some(Self::MountMarker),
                "publish_mount" => Some(Self::MountPublication),
                _ => None,
            };
        }
        match display
            .strip_prefix("<ext4win::request::operation::mutation::MutationRequestOperation>::")?
        {
            "advance_event" => Some(Self::Event),
            "advance_resolution" | "resolve_event" => Some(Self::Resolve),
            "reserve_mutation" => Some(Self::Reserve),
            "prepare_commit" => Some(Self::Commit),
            _ => None,
        }
    }

    /// Sibling phases of one executor cannot keep each other's frames live.
    fn conflicts_with(self, callee: Self) -> bool {
        match (self, callee) {
            (Self::RenameResolve, Self::RenameEdit) | (Self::RenameEdit, Self::RenameResolve) => {
                true
            }
            (
                Self::MountDispatch
                | Self::MountDeltaReplay
                | Self::MountMarker
                | Self::MountPublication,
                Self::MountDispatch
                | Self::MountDeltaReplay
                | Self::MountMarker
                | Self::MountPublication,
            ) => self != callee,
            (
                Self::Event | Self::Resolve | Self::Reserve | Self::Commit,
                Self::Event | Self::Resolve | Self::Reserve | Self::Commit,
            ) => self != callee,
            _ => false,
        }
    }
}

/// Top-level IRP cancel routine shared by pending requests and active slots.
const IRP_CANCEL_CALLBACK: &str = "ext4win::irp::cancel::irp_cancelled";

/// Required per-operation retry and observation timer callback.
const OPERATION_TIMER_CALLBACK: &str = "ext4win::irp::reactor::timers::operation_timer_dpc";

/// Required delayed-close and ownership timer callback.
const ACTOR_TIMER_CALLBACK: &str = "ext4win::irp::reactor::timers::actor_timer_dpc";

/// Linked production roots and protocol boundaries required in the final image map.
/// Discovery ownership is observed at its native channel lifecycle boundary; internal
/// transport helpers may be inlined into the required recognition/query entry points.
const REQUIRED_LINKED_SYMBOLS: &[(&str, &str)] = &[
    ("IRP cancellation callback", "irp_cancelled"),
    ("operation timer callback", "operation_timer_dpc"),
    ("actor timer callback", "actor_timer_dpc"),
    ("lower completion routine", "lower_request_completed"),
    ("accepted mutation publication", "publish_accepted"),
    ("durable commit publication", "publish_commit"),
    ("completion registration import", "IoSetCompletionRoutineEx"),
    ("lower submission import", "IofCallDriver"),
    ("cancel routine exchange", "wdk_sys_IoSetCancelRoutine"),
    ("IRP completion boundary", "wdk_sys_IoCompleteRequest"),
    (
        "private IRP stack selection",
        "wdk_sys_IoGetNextIrpStackLocation",
    ),
    ("native advanced-header allocation", "ext4win_stream_create"),
    (
        "native node stream lifetime binding",
        "ext4win_stream_bind_node_owner",
    ),
    (
        "native volume stream lifetime binding",
        "ext4win_stream_bind_volume_owner",
    ),
    (
        "native stream owner decoding",
        "ext4win_stream_decode_owner",
    ),
    (
        "native section-object identity",
        "ext4win_stream_section_objects",
    ),
    ("native stream size observation", "ext4win_stream_get_sizes"),
    (
        "native stream metadata publication",
        "ext4win_stream_commit_publication",
    ),
    (
        "native namespace metadata query fallback gate",
        "ext4win_stream_set_namespace_query_fallback",
    ),
    ("native stream destruction", "ext4win_stream_destroy"),
    ("paging-file transfer admission", "ext4win_paging_begin"),
    (
        "paging-file transfer completion ownership",
        "ext4win_paging_complete_transfer",
    ),
    (
        "paging-file native header publication",
        "ext4win_stream_mark_paging_file",
    ),
    (
        "paging-file allocation ownership",
        "ext4win_paging_is_special",
    ),
    (
        "paging-file acknowledged prefix query",
        "ext4win_paging_query_prefix",
    ),
    (
        "paging-file owner retirement",
        "ext4win_paging_retire_owner",
    ),
    (
        "allocation-free paging-file dispatch",
        "ext4win_stream_paging_file_dispatch",
    ),
    (
        "cache-map initialization",
        "ext4win_stream_cache_map_initialize",
    ),
    ("cached read boundary", "ext4win_cc_copy_read"),
    ("cached write boundary", "ext4win_cc_copy_write"),
    ("MDL worker preparation", "ext4win_prepare_mdl_completion"),
    ("native cache-page return", "wdk_sys_cc_complete_mdl_write"),
    ("cache flush boundary", "ext4win_cc_flush"),
    ("cache coherency boundary", "ext4win_cc_purge_sections"),
    (
        "cache-map finalization",
        "ext4win_stream_cache_uninitialize",
    ),
    ("oplock FSCTL boundary", "ext4win_stream_oplock_fsctrl"),
    ("oplock package delegation", "FsRtlOplockFsctrlEx"),
    ("oplock conflict boundary", "ext4win_stream_check_oplock"),
    (
        "atomic oplock backout boundary",
        "ext4win_stream_backout_atomic_oplock",
    ),
    ("oplock conflict delegation", "FsRtlCheckOplockEx"),
    ("Fast I/O registration", "ext4win_fast_io_dispatch"),
    ("Fast I/O read callback", "ext4win_fast_io_read"),
    ("Fast I/O write callback", "ext4win_fast_io_write"),
    (
        "Fast I/O basic query callback",
        "ext4win_fast_io_query_basic_info",
    ),
    (
        "Fast I/O standard query callback",
        "ext4win_fast_io_query_standard_info",
    ),
    (
        "Fast I/O network query callback",
        "ext4win_fast_io_query_network_open_info",
    ),
    ("operational ETW registration", "ext4win_trace_register"),
    ("operational ETW event emission", "ext4win_trace_write"),
    ("operational ETW unregister", "ext4win_trace_unregister"),
    ("native full-EA admission", "IoCheckEaBufferValidity"),
    ("physical disk I/O accounting", "FsRtlUpdateDiskCounters"),
    ("process disk I/O accounting", "PsUpdateDiskCounters"),
    (
        "disk charge origin observation",
        "ext4win_observe_disk_origin",
    ),
    ("physical process disk charge", "ext4win_account_process_io"),
    ("disk counter enablement", "PsIsDiskCountersEnabled"),
    (
        "cache disk accounting coordination",
        "CcSetAdditionalCacheAttributesEx",
    ),
    (
        "native volume lifecycle notification",
        "FsRtlNotifyVolumeEvent",
    ),
    ("native tunnel initialization", "FsRtlInitializeTunnelCache"),
    ("I/O Manager media verification", "IoVerifyVolume"),
    ("native tunnel admission", "FsRtlAddToTunnelCache"),
    ("native tunnel lookup", "FsRtlFindInTunnelCache"),
    ("native tunnel release", "FsRtlDeleteTunnelCache"),
    (
        "native directory tunnel retirement",
        "FsRtlDeleteKeyFromTunnelCache",
    ),
    (
        "native reparse admission",
        "FsRtlValidateReparsePointBuffer",
    ),
    ("native ACL initialization", "RtlCreateAcl"),
    ("native ACE placement", "RtlAddAce"),
    (
        "native descriptor initialization",
        "RtlCreateSecurityDescriptor",
    ),
    (
        "native self-relative descriptor construction",
        "RtlAbsoluteToSelfRelativeSD",
    ),
    ("kernel ETW provider registration", "EtwRegister"),
    ("kernel ETW event enable query", "EtwEventEnabled"),
    ("kernel ETW event write", "EtwWrite"),
    ("kernel ETW provider unregister", "EtwUnregister"),
    (
        "GPT volume identity query",
        "ext4win_query_volume_partition",
    ),
    (
        "hidden volume recognition read",
        "ext4win_read_volume_prefix",
    ),
    ("PnP volume publication owner", "publish_volume_interface"),
    (
        "automatic drive-letter assignment owner",
        "assign_volume_drive_letter",
    ),
    (
        "Mount Manager letter request",
        "ext4win_mount_next_drive_letter",
    ),
    (
        "explicit drive-link request",
        "ext4win_mount_create_drive_link",
    ),
    ("volume interface registration", "IoRegisterDeviceInterface"),
    ("volume interface enablement", "IoSetDeviceInterfaceState"),
    (
        "discovery channel acquisition",
        "ext4win_discovery_channel_create",
    ),
    (
        "discovery cancellation and admission closure",
        "ext4win_discovery_channel_close",
    ),
    (
        "discovery completion quiescence observation",
        "ext4win_discovery_channel_idle",
    ),
    (
        "discovery channel retirement",
        "ext4win_discovery_channel_destroy",
    ),
    ("raw-volume operation admission", "raw_volume"),
    (
        "volume sector information observation",
        "FsRtlGetSectorSizeInformation",
    ),
    ("real-device reference acquisition", "ObfReferenceObject"),
    ("passive native worker callback", "passive_work_item"),
];

/// AMD64 COFF machine identifier.
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

/// PE32+ optional-header magic.
const PE32_PLUS_MAGIC: u16 = 0x020b;

/// Native subsystem identifier used by kernel drivers.
const IMAGE_SUBSYSTEM_NATIVE: u16 = 1;

/// Minimum PE32+ optional-header size through the certificate directory entry.
const REQUIRED_OPTIONAL_HEADER_SIZE: usize = 152;

/// Current `WIN_CERTIFICATE` revision emitted by Authenticode tooling.
const WIN_CERT_REVISION_2_0: u16 = 0x0200;

/// PKCS#7 signed-data certificate type used by Authenticode.
const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;

/// Fixed header bytes preceding a `WIN_CERTIFICATE` payload.
const WIN_CERTIFICATE_HEADER_SIZE: usize = 8;

/// The only legal terminal status for an ext4win-created lower IRP completion routine.
const MORE_PROCESSING_REQUIRED_RETURN: &str = "ret i32 -1073741802";

/// Maximum number of independent violation paths printed by one run.
const MAX_REPORTED_VIOLATIONS: usize = 64;

/// Result type used by the analyzer and its command-line boundary.
type GateResult<T> = Result<T, GateError>;

/// A deterministic analysis or artifact-discovery failure.
#[derive(Debug)]
enum GateError {
    /// A filesystem operation failed.
    Io {
        /// Operation being attempted.
        operation: &'static str,
        /// Path associated with the operation.
        path: PathBuf,
        /// Underlying operating-system error.
        source: io::Error,
    },
    /// Memory reservation required by the host-side artifact analysis failed.
    Allocation {
        /// Analyzer structure being reserved.
        purpose: &'static str,
        /// Allocation or capacity failure returned by the collection.
        source: TryReserveError,
    },
    /// The LLVM IR is not structurally usable by the graph gate.
    InvalidIr(String),
    /// The release artifacts do not form one verified production bundle.
    InvalidArtifact(String),
    /// The command-line arguments do not match the gate contract.
    InvalidArguments,
}

impl fmt::Display for GateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                operation,
                path,
                source,
            } => write!(formatter, "{operation} {}: {source}", path.display()),
            Self::Allocation { purpose, source } => {
                write!(formatter, "cannot allocate {purpose}: {source}")
            }
            Self::InvalidIr(detail) => write!(formatter, "invalid LLVM IR: {detail}"),
            Self::InvalidArtifact(detail) => {
                write!(formatter, "invalid release artifact: {detail}")
            }
            Self::InvalidArguments => write!(
                formatter,
                "usage: production-reachability <release-ext4win.ll> <release-ext4win.map> <signed-ext4win.sys>"
            ),
        }
    }
}

impl core::error::Error for GateError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Allocation { source, .. } => Some(source),
            Self::InvalidIr(_) | Self::InvalidArtifact(_) | Self::InvalidArguments => None,
        }
    }
}

/// A normalized opaque-pointer LLVM function signature.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct FunctionSignature {
    /// LLVM return type.
    result: String,
    /// Top-level LLVM argument types.
    parameters: Vec<String>,
    /// Whether the function accepts a variable argument tail.
    variadic: bool,
}

/// Typed indirect targets whose names remain owned by the parsed address-taken set.
type AddressTakenBySignature<'symbols> = BTreeMap<FunctionSignature, Vec<&'symbols str>>;

impl fmt::Display for FunctionSignature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}(", self.result)?;
        let mut separator = "";
        for parameter in &self.parameters {
            write!(formatter, "{separator}{parameter}")?;
            separator = ", ";
        }
        if self.variadic {
            write!(formatter, "{separator}...")?;
        }
        formatter.write_str(")")
    }
}

/// One indirect call site awaiting conservative target expansion.
#[derive(Clone, Debug)]
struct IndirectCall {
    /// Normalized call-site signature.
    signature: FunctionSignature,
    /// Function-local SSA value supplying the callee, without its `%` sigil.
    callee: String,
    /// One-based LLVM IR line number.
    line: usize,
}

/// A defined or declared LLVM function.
#[derive(Debug)]
struct Function {
    /// Human-readable name recovered from LLVM comments.
    display: String,
    /// Normalized function signature.
    signature: FunctionSignature,
    /// Direct calls and callback-address flows.
    edges: BTreeSet<String>,
    /// Direct call targets in LLVM instruction order.
    direct_calls: Vec<String>,
    /// Normalized body instructions and basic-block labels in source order.
    body: Vec<String>,
    /// Indirect call sites in the function body.
    indirect_calls: Vec<IndirectCall>,
    /// Normalized LLVM return instructions in the function body.
    returns: Vec<String>,
    /// Whether LLVM exposes the definition outside the module.
    externally_visible: bool,
    /// Whether the module defines a body; declarations are foreign code.
    defined: bool,
}

/// Parsed production call graph inputs from one LLVM module.
#[derive(Debug)]
struct IrModule {
    /// All function definitions and declarations by LLVM symbol.
    functions: BTreeMap<String, Function>,
    /// Direct LLVM alias relations, resolved before a symbol becomes a graph edge or root.
    aliases: BTreeMap<String, String>,
    /// Functions used as values rather than direct call targets.
    address_taken: BTreeSet<String>,
    /// Explicit production roots.
    roots: BTreeSet<String>,
    /// Functions stored in Rust trait-object vtables, by byte offset within the vtable.
    vtable_slots: BTreeMap<u64, BTreeSet<String>>,
}

/// A categorized path from a production root to a forbidden sink.
#[derive(Debug)]
struct Violation {
    /// Stable category printed before the path.
    category: &'static str,
    /// Human-readable root-to-sink path.
    path: Vec<String>,
}

/// Successful graph construction and its reachability findings.
#[derive(Debug)]
struct AnalysisReport {
    /// Number of functions in the LLVM module.
    function_count: usize,
    /// Number of functions reachable from production roots.
    reachable_count: usize,
    /// Number of address-taken targets used for indirect expansion.
    address_taken_count: usize,
    /// Forbidden or unresolved paths.
    violations: Vec<Violation>,
}

/// Explicit paths for one production artifact bundle.
#[derive(Debug)]
struct ArtifactPaths {
    /// Release LLVM IR emitted by the driver compilation.
    ir: PathBuf,
    /// Link map emitted by the same driver compilation.
    link_map: PathBuf,
    /// Signed package driver copied from that link.
    driver: PathBuf,
}

/// Identity-bearing release inputs loaded from disk.
#[derive(Debug)]
struct ArtifactBundle {
    /// Validated paths supplied on the command line.
    paths: ArtifactPaths,
    /// UTF-8 LLVM IR text.
    ir: String,
    /// Parsed final-image link map.
    link_map: LinkMap,
    /// Shared non-sentinel artifact identity.
    identity: ArtifactIdentity,
    /// Fixed prolog frames of the signed image, addressed by linked symbol.
    frames: LinkedFrames,
}

/// Final-link facts recovered from the MSVC map file.
#[derive(Debug)]
struct LinkMap {
    /// COFF timestamp recorded by the linker.
    timestamp: u32,
    /// Preferred image base recorded by the linker.
    image_base: u64,
    /// Absolute linked address of `DriverEntry`.
    driver_entry: u64,
    /// Absolute linked address of the identity bytes forced into the final image.
    artifact_identity: u64,
}

/// One initialized section of the on-disk PE image.
#[derive(Debug)]
struct PeSection {
    /// Relative virtual address where the section is linked.
    virtual_address: u32,
    /// Bytes actually present in the image file for this section.
    raw_data: core::ops::Range<usize>,
}

/// Final PE facts required to bind the map and signed image.
#[derive(Debug)]
struct PeImage {
    /// COFF timestamp from the image file header.
    timestamp: u32,
    /// Preferred image base from the optional header.
    image_base: u64,
    /// Entry-point relative virtual address.
    entry_rva: u32,
    /// Initialized PE sections used to resolve link-map addresses to file bytes.
    sections: Vec<PeSection>,
}

/// Classification for a forbidden production sink.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Sink {
    /// Rust panic, assertion, unwrap, or expect machinery.
    Panic,
    /// Bounds or slice-contract failure.
    Bounds,
    /// Length-mismatch copying helper.
    Copy,
    /// Standard-library sort machinery or comparator violation.
    Sort,
    /// Allocation failure terminal handler.
    OutOfMemory,
    /// Collection capacity overflow terminal handler.
    CapacityOverflow,
    /// Resumed async/Future execution.
    AsyncResume,
    /// Compiler trap or process abort.
    TrapOrAbort,
    /// Kernel-wide bugcheck boundary.
    KernelBugcheck,
}

impl Sink {
    /// Stable report category.
    const fn category(self) -> &'static str {
        match self {
            Self::Panic => "panic/assert/unwrap",
            Self::Bounds => "bounds/slice trap",
            Self::Copy => "copy trap",
            Self::Sort => "standard sort",
            Self::OutOfMemory => "OOM abort",
            Self::CapacityOverflow => "capacity overflow",
            Self::AsyncResume => "async/Future resume",
            Self::TrapOrAbort => "trap/abort",
            Self::KernelBugcheck => "KeBugCheckEx outside kernel::fatal",
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("production reachability gate error: {error}");
            ExitCode::from(2)
        }
    }
}

/// Binds the input artifacts, analyzes the production graph and prints the verdict.
/// A completed audit with reported violations returns `Ok(false)`.
///
/// # Errors
///
/// Returns an error if the arguments, artifact reads or validation, IR parsing or graph
/// analysis prevent a verdict.
fn run() -> GateResult<bool> {
    let bundle = ArtifactBundle::load(command_line_artifacts()?)?;
    let module = IrModule::parse(&bundle.ir)?;
    drop(bundle.ir);
    let mut stack_violations = Vec::new();
    let expanded_stacks = module.audit_expanded_stacks(&bundle.frames, &mut stack_violations)?;
    drop(bundle.frames);
    let mut report = module.analyze_release()?;
    report.violations.extend(stack_violations);

    println!("production artifact identity: {}", bundle.identity);
    println!("release LLVM IR: {}", bundle.paths.ir.display());
    println!("release link map: {}", bundle.paths.link_map.display());
    println!("signed driver: {}", bundle.paths.driver.display());
    println!(
        "linked image: timestamp {:08x}, base {:016x}, DriverEntry {:016x}",
        bundle.link_map.timestamp, bundle.link_map.image_base, bundle.link_map.driver_entry
    );
    println!(
        "functions: {}, reachable: {}, address-taken: {}",
        report.function_count, report.reachable_count, report.address_taken_count
    );
    for expanded in &expanded_stacks {
        println!("{expanded}");
    }

    if report.violations.is_empty() {
        println!("production-root reachability gate: PASS");
        return Ok(true);
    }

    println!(
        "production-root reachability gate: FAIL ({} path(s))",
        report.violations.len()
    );
    for violation in &report.violations {
        println!("{}: {}", violation.category, violation.path.join(" -> "));
    }
    Ok(false)
}

/// Resolves the three explicit members of a production artifact bundle.
///
/// # Errors
///
/// Returns an error unless LLVM IR, link-map, and signed-driver paths are supplied exactly once.
fn command_line_artifacts() -> GateResult<ArtifactPaths> {
    let mut arguments = env::args_os();
    let _program = arguments.next();
    let ir = arguments.next().ok_or(GateError::InvalidArguments)?;
    let link_map = arguments.next().ok_or(GateError::InvalidArguments)?;
    let driver = arguments.next().ok_or(GateError::InvalidArguments)?;
    if arguments.next().is_some() {
        return Err(GateError::InvalidArguments);
    }
    Ok(ArtifactPaths {
        ir: PathBuf::from(ir),
        link_map: PathBuf::from(link_map),
        driver: PathBuf::from(driver),
    })
}

impl ArtifactBundle {
    /// Loads and binds LLVM IR, link map, and signed PE by independent identities.
    ///
    /// # Errors
    ///
    /// Propagates read, parse and allocation failures. The IR and image identities must agree,
    /// the map must describe the image and its stack frames must be decodable.
    fn load(paths: ArtifactPaths) -> GateResult<Self> {
        let ir = fs::read_to_string(&paths.ir).map_err(|source| GateError::Io {
            operation: "read LLVM IR",
            path: paths.ir.clone(),
            source,
        })?;
        let link_map_text =
            fs::read_to_string(&paths.link_map).map_err(|source| GateError::Io {
                operation: "read link map",
                path: paths.link_map.clone(),
                source,
            })?;
        let driver = fs::read(&paths.driver).map_err(|source| GateError::Io {
            operation: "read signed driver",
            path: paths.driver.clone(),
            source,
        })?;

        let ir_identity = sole_artifact_identity(ir.as_bytes(), "LLVM IR")?;
        let driver_identity = sole_artifact_identity(&driver, "signed driver")?;
        if ir_identity != driver_identity {
            return Err(GateError::InvalidArtifact(format!(
                "LLVM IR identity {ir_identity} does not match signed-driver identity {driver_identity}"
            )));
        }

        let link_map = LinkMap::parse(&link_map_text)?;
        let image = PeImage::parse(&driver)?;
        link_map.verify_image(&image, &driver, &ir_identity)?;
        let frames = LinkedFrames::parse(&link_map_text, driver)?;

        Ok(Self {
            paths,
            ir,
            link_map,
            identity: ir_identity,
            frames,
        })
    }
}

/// Extracts the sole production build identity from artifact bytes.
///
/// # Errors
///
/// Returns an artifact error when no record or more than one distinct record is present, or the
/// only record is the unverified developer-build identity.
fn sole_artifact_identity(bytes: &[u8], artifact: &'static str) -> GateResult<ArtifactIdentity> {
    let mut identities = BTreeSet::new();
    let mut offset = 0_usize;
    while let Some(remaining) = bytes.get(offset..) {
        let Some(record) = remaining.get(..artifact_identity::RECORD_LENGTH) else {
            break;
        };
        if let Some(identity) = BuildIdentity::from_record(record) {
            identities.insert(identity);
        }
        offset = checked_offset(offset, 1, "artifact identity scan")?;
    }

    let mut identities = identities.into_iter();
    match (identities.next(), identities.next()) {
        (Some(BuildIdentity::Production(identity)), None) => Ok(identity),
        (Some(BuildIdentity::Unverified), None) => Err(GateError::InvalidArtifact(format!(
            "{artifact} carries the unverified developer-build identity"
        ))),
        (None, _) | (Some(_), Some(_)) => Err(GateError::InvalidArtifact(format!(
            "{artifact} must contain exactly one artifact identity record"
        ))),
    }
}

impl LinkMap {
    /// Parses final-link identity fields and required production symbols.
    ///
    /// # Errors
    ///
    /// Returns an artifact error when a header field, entry point, or required linked symbol is
    /// absent or malformed.
    fn parse(map: &str) -> GateResult<Self> {
        let timestamp = map
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix("Timestamp is ")
                    .and_then(|value| value.split_whitespace().next())
            })
            .ok_or_else(|| {
                GateError::InvalidArtifact("link map omits its COFF timestamp".to_owned())
            })?;
        let timestamp = parse_hex_u32(timestamp, "link-map timestamp")?;

        let image_base = map
            .lines()
            .find_map(|line| line.trim().strip_prefix("Preferred load address is "))
            .ok_or_else(|| {
                GateError::InvalidArtifact("link map omits its preferred image base".to_owned())
            })?;
        let image_base = parse_hex_u64(image_base.trim(), "link-map image base")?;

        let linked: Vec<_> = pe_unwind::map_symbols(map, image_base)
            .map(|(name, _)| name)
            .collect();
        for (role, symbol) in REQUIRED_LINKED_SYMBOLS {
            if !linked.iter().any(|name| name.contains(symbol)) {
                return Err(GateError::InvalidArtifact(format!(
                    "link map omits {role} symbol containing {symbol}"
                )));
            }
        }
        let driver_entry = linked_symbol_address(map, DRIVER_ENTRY, "DriverEntry")?;
        let artifact_identity =
            linked_symbol_address(map, artifact_identity::SYMBOL, "artifact identity")?;

        Ok(Self {
            timestamp,
            image_base,
            driver_entry,
            artifact_identity,
        })
    }

    /// Verifies that this map describes the supplied final signed image.
    ///
    /// # Errors
    ///
    /// Returns an artifact error on any timestamp, base-address, or entry-point mismatch.
    fn verify_image(
        &self,
        image: &PeImage,
        image_bytes: &[u8],
        identity: &ArtifactIdentity,
    ) -> GateResult<()> {
        if self.timestamp != image.timestamp {
            return Err(GateError::InvalidArtifact(format!(
                "link-map timestamp {:08x} does not match PE timestamp {:08x}",
                self.timestamp, image.timestamp
            )));
        }
        if self.image_base != image.image_base {
            return Err(GateError::InvalidArtifact(format!(
                "link-map image base {:016x} does not match PE image base {:016x}",
                self.image_base, image.image_base
            )));
        }
        let image_entry = image
            .image_base
            .checked_add(u64::from(image.entry_rva))
            .ok_or_else(|| {
                GateError::InvalidArtifact("PE entry-point address overflows u64".to_owned())
            })?;
        if self.driver_entry != image_entry {
            return Err(GateError::InvalidArtifact(format!(
                "linked DriverEntry address {:016x} does not match PE entry point {:016x}",
                self.driver_entry, image_entry
            )));
        }
        let linked_identity = image.artifact_identity(image_bytes, self.artifact_identity)?;
        if &linked_identity != identity {
            return Err(GateError::InvalidArtifact(format!(
                "link-map artifact identity {} resolves to PE identity {linked_identity}, not LLVM identity {identity}",
                self.artifact_identity
            )));
        }
        Ok(())
    }
}

/// Recovers the absolute address recorded for one public symbol in an MSVC map.
///
/// # Errors
///
/// Returns an artifact error when the public-symbol row is absent, malformed, or ambiguous.
fn linked_symbol_address(map: &str, symbol: &str, role: &'static str) -> GateResult<u64> {
    let mut binding = None;
    for (name, address) in pe_unwind::map_rows(map) {
        if name != symbol {
            continue;
        }
        let address = address.ok_or_else(|| {
            GateError::InvalidArtifact(format!("malformed {role} address for {symbol}"))
        })?;
        if binding
            .replace(address)
            .is_some_and(|previous| previous != address)
        {
            return Err(GateError::InvalidArtifact(format!(
                "conflicting {role} addresses for {symbol}"
            )));
        }
    }
    binding.ok_or_else(|| {
        GateError::InvalidArtifact(format!("link map omits the {role} public symbol {symbol}"))
    })
}

impl PeImage {
    /// Checks the AMD64 native PE layout and embedded certificate framing. This parser does
    /// not verify the signature or establish trust in the signer.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent headers, sections or certificate records and propagates failure to
    /// reserve the section list.
    fn parse(image: &[u8]) -> GateResult<Self> {
        if !image.starts_with(b"MZ") {
            return Err(GateError::InvalidArtifact(
                "signed driver has no DOS MZ header".to_owned(),
            ));
        }
        let pe_offset =
            usize::try_from(read_u32(image, 0x3c, "PE header offset")?).map_err(|error| {
                GateError::InvalidArtifact(format!("PE header offset does not fit usize: {error}"))
            })?;
        let signature_end = checked_offset(pe_offset, 4, "PE signature")?;
        let signature = image.get(pe_offset..signature_end).ok_or_else(|| {
            GateError::InvalidArtifact("signed driver has a truncated PE signature".to_owned())
        })?;
        if signature != b"PE\0\0" {
            return Err(GateError::InvalidArtifact(
                "signed driver has an invalid PE signature".to_owned(),
            ));
        }

        let coff = signature_end;
        if read_u16(image, coff, "COFF machine")? != IMAGE_FILE_MACHINE_AMD64 {
            return Err(GateError::InvalidArtifact(
                "signed driver is not an AMD64 image".to_owned(),
            ));
        }
        let section_count = usize::from(read_u16(
            image,
            checked_offset(coff, 2, "COFF section count")?,
            "COFF section count",
        )?);
        if section_count == 0 {
            return Err(GateError::InvalidArtifact(
                "signed driver has no initialized PE sections".to_owned(),
            ));
        }
        let timestamp_offset = checked_offset(coff, 4, "COFF timestamp")?;
        let timestamp = read_u32(image, timestamp_offset, "COFF timestamp")?;
        let optional_size_offset = checked_offset(coff, 16, "optional-header size")?;
        let optional_size = usize::from(read_u16(
            image,
            optional_size_offset,
            "optional-header size",
        )?);
        if optional_size < REQUIRED_OPTIONAL_HEADER_SIZE {
            return Err(GateError::InvalidArtifact(format!(
                "PE32+ optional header is too short for the certificate directory: {optional_size} bytes"
            )));
        }
        let optional = checked_offset(coff, 20, "optional header")?;
        let optional_end = checked_offset(optional, optional_size, "optional header")?;
        if image.get(optional..optional_end).is_none() {
            return Err(GateError::InvalidArtifact(
                "signed driver has a truncated optional header".to_owned(),
            ));
        }
        if read_u16(image, optional, "optional-header magic")? != PE32_PLUS_MAGIC {
            return Err(GateError::InvalidArtifact(
                "signed driver is not PE32+".to_owned(),
            ));
        }

        let entry_offset = checked_offset(optional, 16, "entry-point RVA")?;
        let entry_rva = read_u32(image, entry_offset, "entry-point RVA")?;
        let image_base_offset = checked_offset(optional, 24, "image base")?;
        let image_base = read_u64(image, image_base_offset, "image base")?;
        let subsystem_offset = checked_offset(optional, 68, "subsystem")?;
        if read_u16(image, subsystem_offset, "subsystem")? != IMAGE_SUBSYSTEM_NATIVE {
            return Err(GateError::InvalidArtifact(
                "signed driver does not use the native subsystem".to_owned(),
            ));
        }

        let certificate_offset_field = checked_offset(optional, 144, "certificate offset")?;
        let certificate_size_field = checked_offset(optional, 148, "certificate size")?;
        let certificate_size_field_end = checked_offset(
            certificate_size_field,
            core::mem::size_of::<u32>(),
            "certificate directory",
        )?;
        if certificate_size_field_end > optional_end {
            return Err(GateError::InvalidArtifact(
                "optional header omits the certificate data directory".to_owned(),
            ));
        }
        let certificate_offset = usize::try_from(read_u32(
            image,
            certificate_offset_field,
            "certificate offset",
        )?)
        .map_err(|error| {
            GateError::InvalidArtifact(format!("certificate offset does not fit usize: {error}"))
        })?;
        let certificate_size = usize::try_from(read_u32(
            image,
            certificate_size_field,
            "certificate size",
        )?)
        .map_err(|error| {
            GateError::InvalidArtifact(format!("certificate size does not fit usize: {error}"))
        })?;
        if certificate_offset == 0 || certificate_size == 0 {
            return Err(GateError::InvalidArtifact(
                "signed driver has no embedded Authenticode certificate table".to_owned(),
            ));
        }
        if certificate_offset.checked_rem(8) != Some(0)
            || certificate_size < WIN_CERTIFICATE_HEADER_SIZE
        {
            return Err(GateError::InvalidArtifact(
                "Authenticode certificate table has invalid alignment or length".to_owned(),
            ));
        }
        let certificate_end = checked_offset(
            certificate_offset,
            certificate_size,
            "Authenticode certificate table",
        )?;
        if image
            .get(certificate_offset..certificate_end)
            .is_none_or(<[u8]>::is_empty)
        {
            return Err(GateError::InvalidArtifact(
                "Authenticode certificate table lies outside the driver image".to_owned(),
            ));
        }
        let certificate_length = usize::try_from(read_u32(
            image,
            certificate_offset,
            "WIN_CERTIFICATE length",
        )?)
        .map_err(|error| {
            GateError::InvalidArtifact(format!(
                "WIN_CERTIFICATE length does not fit usize: {error}"
            ))
        })?;
        if certificate_length < WIN_CERTIFICATE_HEADER_SIZE || certificate_length > certificate_size
        {
            return Err(GateError::InvalidArtifact(
                "WIN_CERTIFICATE length lies outside its directory entry".to_owned(),
            ));
        }
        let certificate_revision_offset =
            checked_offset(certificate_offset, 4, "WIN_CERTIFICATE revision")?;
        if read_u16(
            image,
            certificate_revision_offset,
            "WIN_CERTIFICATE revision",
        )? != WIN_CERT_REVISION_2_0
        {
            return Err(GateError::InvalidArtifact(
                "WIN_CERTIFICATE revision is not 2.0".to_owned(),
            ));
        }
        let certificate_type_offset =
            checked_offset(certificate_offset, 6, "WIN_CERTIFICATE type")?;
        if read_u16(image, certificate_type_offset, "WIN_CERTIFICATE type")?
            != WIN_CERT_TYPE_PKCS_SIGNED_DATA
        {
            return Err(GateError::InvalidArtifact(
                "WIN_CERTIFICATE is not PKCS signed data".to_owned(),
            ));
        }

        let section_table = optional_end;
        let section_table_size = section_count.checked_mul(40).ok_or_else(|| {
            GateError::InvalidArtifact("PE section-table size overflows address space".to_owned())
        })?;
        let section_table_end =
            checked_offset(section_table, section_table_size, "PE section table")?;
        if image.get(section_table..section_table_end).is_none() {
            return Err(GateError::InvalidArtifact(
                "signed driver has a truncated PE section table".to_owned(),
            ));
        }
        let mut sections = Vec::new();
        sections
            .try_reserve_exact(section_count)
            .map_err(|source| GateError::Allocation {
                purpose: "PE section table",
                source,
            })?;
        for section_index in 0..section_count {
            let section_offset = checked_offset(
                section_table,
                section_index.checked_mul(40).ok_or_else(|| {
                    GateError::InvalidArtifact(
                        "PE section index overflows address space".to_owned(),
                    )
                })?,
                "PE section header",
            )?;
            let virtual_address = read_u32(
                image,
                checked_offset(section_offset, 12, "PE section virtual address")?,
                "PE section virtual address",
            )?;
            let raw_data_size = usize::try_from(read_u32(
                image,
                checked_offset(section_offset, 16, "PE section raw-data size")?,
                "PE section raw-data size",
            )?)
            .map_err(|error| {
                GateError::InvalidArtifact(format!(
                    "PE section raw-data size does not fit usize: {error}"
                ))
            })?;
            let raw_data_offset = usize::try_from(read_u32(
                image,
                checked_offset(section_offset, 20, "PE section raw-data offset")?,
                "PE section raw-data offset",
            )?)
            .map_err(|error| {
                GateError::InvalidArtifact(format!(
                    "PE section raw-data offset does not fit usize: {error}"
                ))
            })?;
            let raw_data_end =
                checked_offset(raw_data_offset, raw_data_size, "PE section raw data")?;
            if image.get(raw_data_offset..raw_data_end).is_none() {
                return Err(GateError::InvalidArtifact(format!(
                    "PE section {section_index} raw data lies outside the driver image"
                )));
            }
            sections.push(PeSection {
                virtual_address,
                raw_data: raw_data_offset..raw_data_end,
            });
        }

        Ok(Self {
            timestamp,
            image_base,
            entry_rva,
            sections,
        })
    }

    /// Resolves the map-addressed identity bytes from the exact signed PE image.
    ///
    /// # Errors
    ///
    /// Returns an artifact error when the link-map address is outside initialized PE bytes or does
    /// not contain one valid artifact marker.
    fn artifact_identity(&self, image: &[u8], linked_address: u64) -> GateResult<ArtifactIdentity> {
        let rva = linked_address.checked_sub(self.image_base).ok_or_else(|| {
            GateError::InvalidArtifact(format!(
                "link-map artifact symbol address {linked_address:016x} precedes PE image base {:016x}",
                self.image_base
            ))
        })?;
        let rva = u32::try_from(rva).map_err(|error| {
            GateError::InvalidArtifact(format!(
                "link-map artifact symbol RVA does not fit u32: {error}"
            ))
        })?;
        let marker_end = u64::from(rva)
            .checked_add(
                u64::try_from(artifact_identity::RECORD_LENGTH).map_err(|error| {
                    GateError::InvalidArtifact(format!(
                        "artifact marker length does not fit u64: {error}"
                    ))
                })?,
            )
            .ok_or_else(|| {
                GateError::InvalidArtifact("artifact marker RVA overflows".to_owned())
            })?;
        for section in &self.sections {
            let section_start = u64::from(section.virtual_address);
            let section_length = u64::try_from(section.raw_data.len()).map_err(|error| {
                GateError::InvalidArtifact(format!("PE section length does not fit u64: {error}"))
            })?;
            let section_end = section_start.checked_add(section_length).ok_or_else(|| {
                GateError::InvalidArtifact("PE section RVA range overflows".to_owned())
            })?;
            if u64::from(rva) < section_start || marker_end > section_end {
                continue;
            }
            let within_section = u64::from(rva).checked_sub(section_start).ok_or_else(|| {
                GateError::InvalidArtifact(
                    "artifact marker RVA precedes its containing section".to_owned(),
                )
            })?;
            let within_section = usize::try_from(within_section).map_err(|error| {
                GateError::InvalidArtifact(format!(
                    "artifact marker section offset does not fit usize: {error}"
                ))
            })?;
            let marker_offset = checked_offset(
                section.raw_data.start,
                within_section,
                "artifact marker file offset",
            )?;
            let marker_end = checked_offset(
                marker_offset,
                artifact_identity::RECORD_LENGTH,
                "artifact marker file range",
            )?;
            let marker = image.get(marker_offset..marker_end).ok_or_else(|| {
                GateError::InvalidArtifact(
                    "artifact marker lies outside the driver image".to_owned(),
                )
            })?;
            return sole_artifact_identity(marker, "link-map-addressed signed-driver marker");
        }
        Err(GateError::InvalidArtifact(format!(
            "link-map artifact symbol address {linked_address:016x} does not resolve to initialized PE bytes"
        )))
    }
}

/// Parses one hexadecimal `u32` artifact field.
///
/// # Errors
///
/// Returns an artifact error when `value` is not representable hexadecimal `u32` text.
fn parse_hex_u32(value: &str, field: &'static str) -> GateResult<u32> {
    u32::from_str_radix(value, 16)
        .map_err(|error| GateError::InvalidArtifact(format!("{field} is not hexadecimal: {error}")))
}

/// Parses one hexadecimal `u64` artifact field.
///
/// # Errors
///
/// Returns an artifact error when `value` is not representable hexadecimal `u64` text.
fn parse_hex_u64(value: &str, field: &'static str) -> GateResult<u64> {
    u64::from_str_radix(value, 16)
        .map_err(|error| GateError::InvalidArtifact(format!("{field} is not hexadecimal: {error}")))
}

/// Adds a PE offset without permitting wraparound.
///
/// # Errors
///
/// Returns an artifact error when the sum is not representable as `usize`.
fn checked_offset(base: usize, additional: usize, field: &'static str) -> GateResult<usize> {
    base.checked_add(additional).ok_or_else(|| {
        GateError::InvalidArtifact(format!("{field} offset overflows address space"))
    })
}

/// Reads a little-endian `u16` from a checked PE byte range.
///
/// # Errors
///
/// Returns an artifact error when the offset overflows or the field is truncated.
fn read_u16(bytes: &[u8], offset: usize, field: &'static str) -> GateResult<u16> {
    let end = checked_offset(offset, core::mem::size_of::<u16>(), field)?;
    let value: &[u8; 2] = bytes
        .get(offset..end)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| GateError::InvalidArtifact(format!("{field} is truncated")))?;
    Ok(u16::from_le_bytes(*value))
}

/// Reads a little-endian `u32` from a checked PE byte range.
///
/// # Errors
///
/// Returns an artifact error when the offset overflows or the field is truncated.
fn read_u32(bytes: &[u8], offset: usize, field: &'static str) -> GateResult<u32> {
    let end = checked_offset(offset, core::mem::size_of::<u32>(), field)?;
    let value: &[u8; 4] = bytes
        .get(offset..end)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| GateError::InvalidArtifact(format!("{field} is truncated")))?;
    Ok(u32::from_le_bytes(*value))
}

/// Reads a little-endian `u64` from a checked PE byte range.
///
/// # Errors
///
/// Returns an artifact error when the offset overflows or the field is truncated.
fn read_u64(bytes: &[u8], offset: usize, field: &'static str) -> GateResult<u64> {
    let end = checked_offset(offset, core::mem::size_of::<u64>(), field)?;
    let value: &[u8; 8] = bytes
        .get(offset..end)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| GateError::InvalidArtifact(format!("{field} is truncated")))?;
    Ok(u64::from_le_bytes(*value))
}

impl IrModule {
    /// Parses function declarations first, then builds body edges and roots.
    ///
    /// # Errors
    ///
    /// Returns an invalid-IR error when a function header, graph edge, or the
    /// required `DriverEntry` root cannot be represented.
    fn parse(ir: &str) -> GateResult<Self> {
        let mut functions = BTreeMap::new();
        let mut aliases = BTreeMap::new();
        let mut vtable_slots = BTreeMap::<u64, BTreeSet<String>>::new();
        let mut pending_display: Option<String> = None;
        let mut inside_function = false;

        for (zero_based_line, line) in ir.lines().enumerate() {
            let trimmed = line.trim();
            if inside_function {
                if trimmed == "}" {
                    inside_function = false;
                }
                continue;
            }
            if let Some(comment) = function_name_comment(trimmed) {
                pending_display = Some(comment.to_owned());
                continue;
            }
            if let Some((symbol, target)) = parse_alias_definition(trimmed)? {
                if aliases.insert(symbol.clone(), target).is_some() {
                    return Err(GateError::InvalidIr(format!("duplicate alias {symbol}")));
                }
                continue;
            }
            if let Some(slots) = stack::parse_vtable(trimmed)? {
                for (offset, symbol) in slots {
                    vtable_slots.entry(offset).or_default().insert(symbol);
                }
                continue;
            }
            let definition = trimmed.starts_with("define ");
            let declaration = trimmed.starts_with("declare ");
            if !definition && !declaration {
                continue;
            }

            let symbol = function_symbol(trimmed).ok_or_else(|| {
                GateError::InvalidIr(format!(
                    "function without a symbol at line {}",
                    zero_based_line.saturating_add(1)
                ))
            })?;
            let signature = parse_function_signature(trimmed, &symbol).ok_or_else(|| {
                GateError::InvalidIr(format!(
                    "function signature could not be parsed for {symbol} at line {}",
                    zero_based_line.saturating_add(1)
                ))
            })?;
            let display = pending_display.take().unwrap_or_else(|| symbol.clone());
            let externally_visible = definition && definition_is_externally_visible(trimmed);
            functions.insert(
                symbol,
                Function {
                    display,
                    signature,
                    edges: BTreeSet::new(),
                    direct_calls: Vec::new(),
                    body: Vec::new(),
                    indirect_calls: Vec::new(),
                    returns: Vec::new(),
                    externally_visible,
                    defined: definition,
                },
            );
            inside_function = definition;
        }

        let mut module = Self {
            functions,
            aliases,
            address_taken: BTreeSet::new(),
            roots: BTreeSet::new(),
            vtable_slots,
        };
        module.collect_edges(ir)?;
        module.collect_roots()?;
        Ok(module)
    }

    /// Resolves a symbol through direct aliases to one declared or defined function.
    ///
    /// # Errors
    ///
    /// Rejects alias cycles rather than discarding their execution edges. Data references
    /// return `None`; a caller using the symbol as a callee must reject that result.
    fn function_reference(&self, symbol: &str) -> GateResult<Option<String>> {
        let mut current = symbol;
        let mut visited = BTreeSet::new();
        while let Some(target) = self.aliases.get(current) {
            if !visited.insert(current) {
                return Err(GateError::InvalidIr(format!("cyclic alias {symbol}")));
            }
            current = target;
        }
        Ok(self
            .functions
            .contains_key(current)
            .then(|| current.to_owned()))
    }

    /// Collects direct calls, function-address flows, and indirect call sites.
    ///
    /// # Errors
    ///
    /// Returns an invalid-IR error when a symbol or function body boundary is
    /// malformed.
    fn collect_edges(&mut self, ir: &str) -> GateResult<()> {
        let mut current_function: Option<String> = None;
        let mut external_global = false;

        for (zero_based_line, line) in ir.lines().enumerate() {
            let trimmed = line.trim();
            if current_function.is_none() && trimmed.starts_with("define ") {
                current_function = function_symbol(trimmed);
                external_global = false;
                continue;
            }
            if current_function.is_none() && trimmed.starts_with("declare ") {
                external_global = false;
                continue;
            }
            if let Some(caller) = current_function.as_ref() {
                if trimmed == "}" {
                    current_function = None;
                    continue;
                }
                if trimmed.starts_with(';') {
                    continue;
                }
                self.collect_body_line(caller, line, zero_based_line.saturating_add(1))?;
                continue;
            }

            if trimmed.starts_with('@') && trimmed.contains(" = ") {
                external_global = !trimmed.contains(" private ")
                    && !trimmed.contains(" internal ")
                    && !trimmed.starts_with("@llvm.");
            } else if trimmed.is_empty()
                || trimmed.starts_with("declare ")
                || trimmed.starts_with("attributes ")
                || trimmed.starts_with('!')
                || trimmed.starts_with(';')
            {
                external_global = false;
            }

            let references = symbol_references(line)?;
            for reference in references {
                let Some(reference) = self.function_reference(reference)? else {
                    continue;
                };
                self.address_taken.insert(reference.clone());
                if external_global {
                    self.roots.insert(reference);
                }
            }
        }
        Ok(())
    }

    /// Adds graph facts recovered from one LLVM instruction line.
    ///
    /// # Errors
    ///
    /// Returns an invalid-IR error when `caller` is absent or a symbol boundary
    /// cannot be decoded.
    fn collect_body_line(
        &mut self,
        caller: &str,
        line: &str,
        line_number: usize,
    ) -> GateResult<()> {
        let call = parse_call_site(line);
        let direct_target = call
            .as_ref()
            .and_then(|site| site.direct_target.as_deref())
            .map(|symbol| {
                self.function_reference(symbol)?.ok_or_else(|| {
                    GateError::InvalidIr(format!(
                        "unresolved direct call to {symbol} at LLVM IR line {line_number}"
                    ))
                })
            })
            .transpose()?;
        let references = symbol_references(line)?;
        let mut known_references = Vec::new();
        for reference in references {
            if let Some(reference) = self.function_reference(reference)? {
                known_references.push(reference);
            }
        }

        let caller_node = self.functions.get_mut(caller).ok_or_else(|| {
            GateError::InvalidIr(format!("body found for unknown function {caller}"))
        })?;
        let trimmed = line.trim();
        caller_node.body.push(trimmed.to_owned());
        if trimmed.starts_with("ret ") {
            let return_instruction = trimmed
                .split_once(',')
                .map_or(trimmed, |(instruction, _metadata)| instruction);
            caller_node.returns.push(return_instruction.to_owned());
        }
        for reference in known_references {
            if direct_target.as_ref() == Some(&reference) {
                caller_node.direct_calls.push(reference.clone());
                caller_node.edges.insert(reference);
            } else {
                caller_node.edges.insert(reference.clone());
                self.address_taken.insert(reference);
            }
        }
        if let Some(site) = call
            && let Some(callee) = site.indirect_callee
        {
            caller_node.indirect_calls.push(IndirectCall {
                signature: site.signature,
                callee,
                line: line_number,
            });
        }
        Ok(())
    }

    /// Adds exported definitions and the driver entry point as roots.
    ///
    /// # Errors
    ///
    /// Rejects an absent entry point or an entry-point alias without a concrete function.
    fn collect_roots(&mut self) -> GateResult<()> {
        let entry = self.function_reference(DRIVER_ENTRY)?.ok_or_else(|| {
            GateError::InvalidIr(
                "DriverEntry definition is absent from the release module".to_owned(),
            )
        })?;
        self.roots.insert(entry);
        for (symbol, function) in &self.functions {
            if function.externally_visible {
                self.roots.insert(symbol.clone());
            }
        }
        Ok(())
    }

    /// Adds the release-contract violations to the production-root reachability report.
    ///
    /// # Errors
    ///
    /// Returns an invalid-IR error if a graph node or path needed by the analysis cannot be
    /// resolved. A reported contract violation does not itself cause an error.
    fn analyze_release(mut self) -> GateResult<AnalysisReport> {
        let mut report = self.analyze_root_reachability()?;
        self.audit_release_contracts(&mut report.violations)?;
        Ok(report)
    }

    /// Resolves indirect calls and computes root-to-sink paths.
    ///
    /// # Errors
    ///
    /// A reachable function must have a graph node. Displaying a violation also requires an
    /// intact predecessor chain; a cycle in the call graph alone does not fail this walk.
    fn analyze_root_reachability(&mut self) -> GateResult<AnalysisReport> {
        let address_taken_by_signature =
            Self::address_taken_by_signature(&self.address_taken, &self.functions);
        let mut unresolved = BTreeMap::<String, Vec<IndirectCall>>::new();

        for (caller, function) in &mut self.functions {
            for indirect in &function.indirect_calls {
                let candidates = address_taken_by_signature.get(&indirect.signature);
                if let Some(candidates) = candidates.filter(|candidates| !candidates.is_empty()) {
                    function
                        .edges
                        .extend(candidates.iter().copied().map(str::to_owned));
                } else {
                    unresolved
                        .entry(caller.clone())
                        .or_default()
                        .push(indirect.clone());
                }
            }
        }

        let mut predecessors = BTreeMap::<String, Option<String>>::new();
        let mut queue = VecDeque::<String>::new();
        for root in &self.roots {
            if self.functions.contains_key(root) && !predecessors.contains_key(root) {
                predecessors.insert(root.clone(), None);
                queue.push_back(root.clone());
            }
        }

        while let Some(caller) = queue.pop_front() {
            let function = self.functions.get(&caller).ok_or_else(|| {
                GateError::InvalidIr(format!("reachable function {caller} disappeared"))
            })?;
            for callee in &function.edges {
                if !predecessors.contains_key(callee) {
                    predecessors.insert(callee.clone(), Some(caller.clone()));
                    queue.push_back(callee.clone());
                }
            }
        }

        let mut violations = Vec::new();
        let mut reported_sort_callers = BTreeSet::<String>::new();
        for symbol in predecessors.keys() {
            if violations.len() >= MAX_REPORTED_VIOLATIONS {
                break;
            }
            let function = self.functions.get(symbol).ok_or_else(|| {
                GateError::InvalidIr(format!("reachable symbol {symbol} has no function node"))
            })?;
            let Some(sink) = classify_sink(symbol, &function.display) else {
                continue;
            };
            if predecessor_contains_forbidden_sink(symbol, &predecessors, &self.functions) {
                continue;
            }
            if sink == Sink::Sort {
                let caller = predecessors
                    .get(symbol)
                    .and_then(Option::as_ref)
                    .cloned()
                    .unwrap_or_else(|| symbol.clone());
                if !reported_sort_callers.insert(caller) {
                    continue;
                }
            }
            if sink == Sink::KernelBugcheck
                && bugcheck_predecessor_is_allowed(symbol, &predecessors, &self.functions)
            {
                continue;
            }
            violations.push(Violation {
                category: sink.category(),
                path: display_path(symbol, &predecessors, &self.functions)?,
            });
        }

        self.append_reachable_unresolved_indirect_calls(
            &predecessors,
            &unresolved,
            &mut violations,
        )?;

        Ok(AnalysisReport {
            function_count: self.functions.len(),
            reachable_count: predecessors.len(),
            address_taken_count: self.address_taken.len(),
            violations,
        })
    }

    /// Applies lower-IRP and publication contracts that are stricter than general root
    /// reachability.
    ///
    /// # Errors
    ///
    /// Returns an invalid-IR error when a contract path cannot be reconstructed.
    fn audit_release_contracts(&self, violations: &mut Vec<Violation>) -> GateResult<()> {
        self.audit_lower_submission(violations);
        self.audit_lower_completion_returns(violations);
        self.audit_operation_stack(violations)?;
        self.audit_nonallocating_callbacks(violations)?;
        self.audit_publications(violations)
    }

    /// Operation phases must return to their executor rather than accumulate kernel stack frames.
    /// This checks direct recursion in emitted code; unrelated library recursion and indirect
    /// callback reachability do not imply recursive operation execution.
    ///
    /// # Errors
    ///
    /// Returns an invalid-IR error if a direct call names a missing function.
    fn audit_operation_stack(&self, violations: &mut Vec<Violation>) -> GateResult<()> {
        for (root, function) in &self.functions {
            let display = function.display.as_str();
            let phase = OperationStackPhase::from_display(display);
            let owner = display
                .strip_prefix('<')
                .and_then(|display| display.split_once(">::"))
                .map(|(owner, _)| owner.split_once(" as ").map_or(owner, |(owner, _)| owner));
            if phase.is_none()
                && !matches!(
                    owner,
                    Some(
                        "ext4_core::volume::mount::MountOperation"
                            | "ext4_core::volume::mount::probe::MountProbeOperation"
                            | "ext4_core::volume::mount::probe::ExternalJournalProbeOperation"
                            | "ext4_core::volume::operation::EpochReadOperation"
                            | "ext4_core::volume::operation::MutationResolveOperation"
                            | "ext4_core::volume::operation::MutationResolveReady"
                            | "ext4_core::volume::directory_read::DirectoryReadOperation"
                            | "ext4_core::volume::trim::TrimScanOperation"
                            | "ext4_core::volume::media_verification::MediaVerificationOperation"
                            | "ext4_core::volume::mmp::MmpOperation"
                            | "ext4_core::volume::close::CleanCloseOperation"
                            | "ext4win::request::operation::directory::DirectoryRequestOperation"
                            | "ext4win::request::operation::read::ReadRequestOperation"
                            | "ext4win::request::operation::mdl::MdlOperation"
                    )
                )
            {
                continue;
            }
            if violations.len() >= MAX_REPORTED_VIOLATIONS {
                break;
            }
            let root = root.as_str();
            let mut predecessors = BTreeMap::from([(root, None)]);
            let mut queue = VecDeque::from([root]);
            'search: while let Some(caller) = queue.pop_front() {
                let node = self.functions.get(caller).ok_or_else(|| {
                    GateError::InvalidIr(format!(
                        "operation stack audit function {caller} is absent"
                    ))
                })?;
                for callee in &node.direct_calls {
                    let callee = callee.as_str();
                    if callee == root {
                        let mut path = display_path(caller, &predecessors, &self.functions)?;
                        path.push(function.display.clone());
                        violations.push(Violation {
                            category: "recursive operation execution",
                            path,
                        });
                        break 'search;
                    }
                    if let Some(phase) = phase
                        && let Some(callee) = self.functions.get(callee)
                        && OperationStackPhase::from_display(&callee.display)
                            .is_some_and(|callee_phase| phase.conflicts_with(callee_phase))
                    {
                        let mut path = display_path(caller, &predecessors, &self.functions)?;
                        path.push(callee.display.clone());
                        violations.push(Violation {
                            category: "nested operation execution phases",
                            path,
                        });
                        break 'search;
                    }
                    if !predecessors.contains_key(callee) {
                        predecessors.insert(callee, Some(caller));
                        queue.push_back(callee);
                    }
                }
            }
        }
        Ok(())
    }

    /// Requires exactly one lower call on every defined returning registration-success path.
    fn audit_lower_submission(&self, violations: &mut Vec<Violation>) {
        let mut registration_sites = 0_usize;
        for function in self.functions.values() {
            let registrations: Vec<usize> = function
                .body
                .iter()
                .enumerate()
                .filter_map(|(index, instruction)| {
                    instruction_calls(instruction, "IoSetCompletionRoutineEx").then_some(index)
                })
                .collect();
            if registrations.is_empty() {
                continue;
            }
            registration_sites = registration_sites.saturating_add(registrations.len());
            let submissions = function
                .body
                .iter()
                .filter(|instruction| instruction_calls(instruction, "IofCallDriver"))
                .count();
            let paired = registrations.len() == submissions
                && registrations.iter().copied().all(|registration| {
                    registration_success_calls_driver(&function.body, registration)
                });
            if !paired && violations.len() < MAX_REPORTED_VIOLATIONS {
                violations.push(Violation {
                    category: "lower submission protocol",
                    path: vec![
                        function.display.clone(),
                        "IoSetCompletionRoutineEx success must reach exactly one IofCallDriver"
                            .to_owned(),
                    ],
                });
            }
        }
        if registration_sites == 0 && violations.len() < MAX_REPORTED_VIOLATIONS {
            violations.push(Violation {
                category: "lower submission protocol",
                path: vec!["release module has no lower completion registration site".to_owned()],
            });
        }
    }

    /// Requires every concrete private-lower-IRP completion to stop I/O Manager processing.
    fn audit_lower_completion_returns(&self, violations: &mut Vec<Violation>) {
        let completions: Vec<&Function> = self
            .functions
            .values()
            .filter(|function| {
                function
                    .display
                    .starts_with("ext4win::irp::lower::lower_request_completed::<")
            })
            .collect();
        if completions.is_empty() && violations.len() < MAX_REPORTED_VIOLATIONS {
            violations.push(Violation {
                category: "lower completion protocol",
                path: vec!["release module has no private lower completion routine".to_owned()],
            });
            return;
        }
        for completion in completions {
            if !completion.returns.is_empty()
                && completion
                    .returns
                    .iter()
                    .all(|instruction| instruction == MORE_PROCESSING_REQUIRED_RETURN)
            {
                continue;
            }
            if violations.len() >= MAX_REPORTED_VIOLATIONS {
                return;
            }
            violations.push(Violation {
                category: "lower completion protocol",
                path: vec![
                    completion.display.clone(),
                    "every return must be STATUS_MORE_PROCESSING_REQUIRED".to_owned(),
                ],
            });
        }
    }

    /// Rejects allocation and blocking waits reachable from lower completion, IRP cancellation, or
    /// reactor callbacks.
    ///
    /// # Errors
    ///
    /// Returns an invalid-IR error when a callback path cannot be reconstructed.
    fn audit_nonallocating_callbacks(&self, violations: &mut Vec<Violation>) -> GateResult<()> {
        let roots: BTreeSet<String> = self
            .functions
            .iter()
            .filter_map(|(symbol, function)| {
                is_nonallocating_callback(&function.display).then_some(symbol.clone())
            })
            .collect();
        for required in [
            IRP_CANCEL_CALLBACK,
            OPERATION_TIMER_CALLBACK,
            ACTOR_TIMER_CALLBACK,
        ] {
            if self
                .functions
                .values()
                .any(|function| function.display == required)
            {
                continue;
            }
            if violations.len() < MAX_REPORTED_VIOLATIONS {
                violations.push(Violation {
                    category: "callback protocol",
                    path: vec![format!("required release callback is absent: {required}")],
                });
            }
        }
        let predecessors = self.predecessors_from(&roots)?;
        let unresolved = self.unresolved_indirect_calls();
        self.append_reachable_unresolved_indirect_calls(&predecessors, &unresolved, violations)?;
        for symbol in predecessors.keys() {
            if violations.len() >= MAX_REPORTED_VIOLATIONS {
                break;
            }
            let function = self.functions.get(symbol).ok_or_else(|| {
                GateError::InvalidIr(format!("callback symbol {symbol} has no function node"))
            })?;
            if !is_callback_forbidden_sink(symbol, &function.display) {
                continue;
            }
            violations.push(Violation {
                category: "callback allocation/blocking",
                path: display_path(symbol, &predecessors, &self.functions)?,
            });
        }
        Ok(())
    }

    /// Rejects allocation, collection growth, or mutable CNG object creation reachable from a
    /// publication root, and every root missing from the release artifact.
    ///
    /// # Errors
    ///
    /// Returns an invalid-IR error when an allocation path cannot be reconstructed.
    fn audit_publications(&self, violations: &mut Vec<Violation>) -> GateResult<()> {
        let mut roots = BTreeSet::<String>::new();
        for root in PUBLICATION_ROOTS {
            let previous = roots.len();
            roots.extend(self.functions.iter().filter_map(|(symbol, function)| {
                (function.display == root).then_some(symbol.clone())
            }));
            if roots.len() == previous && violations.len() < MAX_REPORTED_VIOLATIONS {
                violations.push(Violation {
                    category: "publication allocation",
                    path: vec![format!("required release audit root is absent: {root}")],
                });
            }
        }
        let predecessors = self.predecessors_from(&roots)?;
        let unresolved = self.unresolved_indirect_calls();
        self.append_reachable_unresolved_indirect_calls(&predecessors, &unresolved, violations)?;
        for symbol in predecessors.keys() {
            if violations.len() >= MAX_REPORTED_VIOLATIONS {
                break;
            }
            let function = self.functions.get(symbol).ok_or_else(|| {
                GateError::InvalidIr(format!("publication symbol {symbol} has no function node"))
            })?;
            if !is_publication_allocation_sink(symbol, &function.display) {
                continue;
            }
            violations.push(Violation {
                category: "publication allocation",
                path: display_path(symbol, &predecessors, &self.functions)?,
            });
        }
        Ok(())
    }

    /// Computes shortest call paths from an explicit audit root set.
    ///
    /// # Errors
    ///
    /// Returns an invalid-IR error when a reachable function node is absent.
    fn predecessors_from(
        &self,
        roots: &BTreeSet<String>,
    ) -> GateResult<BTreeMap<String, Option<String>>> {
        let mut predecessors = BTreeMap::<String, Option<String>>::new();
        let mut queue = VecDeque::<String>::new();
        for root in roots {
            if self.functions.contains_key(root) && !predecessors.contains_key(root) {
                predecessors.insert(root.clone(), None);
                queue.push_back(root.clone());
            }
        }
        while let Some(caller) = queue.pop_front() {
            let function = self.functions.get(&caller).ok_or_else(|| {
                GateError::InvalidIr(format!("audit function {caller} disappeared"))
            })?;
            for callee in &function.edges {
                if !predecessors.contains_key(callee) {
                    predecessors.insert(callee.clone(), Some(caller.clone()));
                    queue.push_back(callee.clone());
                }
            }
        }
        Ok(predecessors)
    }

    /// Recomputes the indirect call sites that have no compatible address-taken target.
    fn unresolved_indirect_calls(&self) -> BTreeMap<String, Vec<IndirectCall>> {
        let address_taken_by_signature =
            Self::address_taken_by_signature(&self.address_taken, &self.functions);
        let mut unresolved = BTreeMap::<String, Vec<IndirectCall>>::new();
        for (caller, function) in &self.functions {
            for indirect in &function.indirect_calls {
                let has_candidate = address_taken_by_signature
                    .get(&indirect.signature)
                    .is_some_and(|candidates| !candidates.is_empty());
                if !has_candidate {
                    unresolved
                        .entry(caller.clone())
                        .or_default()
                        .push(indirect.clone());
                }
            }
        }
        unresolved
    }

    /// Reports unresolved execution reachable from any audit-root-specific traversal.
    ///
    /// # Errors
    ///
    /// Returns an invalid-IR error when a path to the unresolved call cannot be reconstructed.
    fn append_reachable_unresolved_indirect_calls(
        &self,
        predecessors: &BTreeMap<String, Option<String>>,
        unresolved: &BTreeMap<String, Vec<IndirectCall>>,
        violations: &mut Vec<Violation>,
    ) -> GateResult<()> {
        for (caller, calls) in unresolved {
            if violations.len() >= MAX_REPORTED_VIOLATIONS {
                break;
            }
            if !predecessors.contains_key(caller) {
                continue;
            }
            for call in calls {
                if violations.len() >= MAX_REPORTED_VIOLATIONS {
                    break;
                }
                let mut path = display_path(caller, predecessors, &self.functions)?;
                path.push(format!(
                    "unresolved indirect call at LLVM IR line {} [{}]",
                    call.line, call.signature
                ));
                violations.push(Violation {
                    category: "unresolved indirect call",
                    path,
                });
            }
        }
        Ok(())
    }

    /// Groups address-taken functions by normalized LLVM signature.
    /// Each bucket owns one key; candidate names borrow the unchanged address-taken set.
    fn address_taken_by_signature<'symbols>(
        address_taken: &'symbols BTreeSet<String>,
        functions: &BTreeMap<String, Function>,
    ) -> AddressTakenBySignature<'symbols> {
        let mut grouped = AddressTakenBySignature::new();
        for symbol in address_taken {
            let Some(function) = functions.get(symbol) else {
                continue;
            };
            if let Some(candidates) = grouped.get_mut(&function.signature) {
                candidates.push(symbol.as_str());
            } else {
                grouped
                    .entry(function.signature.clone())
                    .or_default()
                    .push(symbol.as_str());
            }
        }
        grouped
    }
}

/// Intermediate representation of one direct or indirect call instruction.
#[derive(Debug)]
struct ParsedCallSite {
    /// Direct LLVM target, or `None` for an indirect call.
    direct_target: Option<String>,
    /// Local SSA callee of an indirect call, or `None` for a direct call.
    indirect_callee: Option<String>,
    /// Normalized call-site signature.
    signature: FunctionSignature,
    /// Top-level argument texts in call order.
    arguments: Vec<String>,
}

/// Parses a `call` or `invoke` instruction while tolerating LLVM attributes.
fn parse_call_site(line: &str) -> Option<ParsedCallSite> {
    let trimmed = line.trim();
    if trimmed.starts_with(';') {
        return None;
    }
    let (instruction_start, instruction_length) = call_instruction_start(line)?;
    let after_instruction = line.get(instruction_start.saturating_add(instruction_length)..)?;
    let direct = callable_symbol(after_instruction, '@');
    let indirect = callable_symbol(after_instruction, '%');
    let (callee_start, arguments_start, direct_target, indirect_callee) = match (direct, indirect) {
        (
            Some((start, _arguments, _symbol)),
            Some((indirect_start, indirect_arguments, callee)),
        ) if indirect_start < start => (indirect_start, indirect_arguments, None, Some(callee)),
        (Some((start, arguments, symbol)), _) => (start, arguments, Some(symbol), None),
        (None, Some((start, arguments, callee))) => (start, arguments, None, Some(callee)),
        (None, None) => return None,
    };
    let arguments_end = matching_delimiter(after_instruction, arguments_start, '(', ')')?;
    let prefix = after_instruction.get(..callee_start)?;
    let arguments = after_instruction.get(arguments_start.saturating_add(1)..arguments_end)?;
    Some(ParsedCallSite {
        direct_target,
        indirect_callee,
        signature: signature_from_parts(prefix, arguments),
        arguments: split_top_level(arguments, ',')
            .into_iter()
            .map(|argument| argument.trim().to_owned())
            .filter(|argument| !argument.is_empty())
            .collect(),
    })
}

/// Locates the call-like instruction word and returns its byte range.
fn call_instruction_start(line: &str) -> Option<(usize, usize)> {
    let call = line.find("call ").map(|position| (position, "call ".len()));
    let invoke = line
        .find("invoke ")
        .map(|position| (position, "invoke ".len()));
    match (call, invoke) {
        (Some(call_site), Some(invoke_site)) if invoke_site.0 < call_site.0 => Some(invoke_site),
        (Some(call_site), _) => Some(call_site),
        (None, invoke_site) => invoke_site,
    }
}

/// Finds a symbol immediately followed by an argument list.
fn callable_symbol(input: &str, marker: char) -> Option<(usize, usize, String)> {
    for (position, character) in input.char_indices() {
        if character != marker {
            continue;
        }
        let symbol_start = position.saturating_add(marker.len_utf8());
        let tail = input.get(symbol_start..)?;
        let symbol_length = tail
            .char_indices()
            .take_while(|(_, candidate)| is_llvm_symbol_character(*candidate))
            .map(|(offset, candidate)| offset.saturating_add(candidate.len_utf8()))
            .last()?;
        let symbol_end = symbol_start.saturating_add(symbol_length);
        let after_symbol = input.get(symbol_end..)?.trim_start();
        if !after_symbol.starts_with('(') {
            continue;
        }
        let whitespace = input
            .get(symbol_end..)?
            .len()
            .saturating_sub(after_symbol.len());
        let arguments_start = symbol_end.saturating_add(whitespace);
        let symbol = input.get(symbol_start..symbol_end)?.to_owned();
        return Some((position, arguments_start, symbol));
    }
    None
}

/// Extracts a function symbol from a definition or declaration header.
fn function_symbol(header: &str) -> Option<String> {
    callable_symbol(header, '@').map(|(_, _, symbol)| symbol)
}

/// Parses the signature from a function header.
fn parse_function_signature(header: &str, symbol: &str) -> Option<FunctionSignature> {
    let marker = format!("@{symbol}");
    let symbol_start = header.find(&marker)?;
    let arguments_start = header
        .get(symbol_start.saturating_add(marker.len())..)?
        .find('(')?
        .saturating_add(symbol_start)
        .saturating_add(marker.len());
    let arguments_end = matching_delimiter(header, arguments_start, '(', ')')?;
    let prefix = header.get(..symbol_start)?;
    let arguments = header.get(arguments_start.saturating_add(1)..arguments_end)?;
    Some(signature_from_parts(prefix, arguments))
}

/// Normalizes a return prefix and a comma-separated argument list.
fn signature_from_parts(prefix: &str, arguments: &str) -> FunctionSignature {
    let result = last_llvm_type(prefix).unwrap_or_else(|| "?".to_owned());
    let mut parameters = Vec::new();
    let mut variadic = false;
    for argument in split_top_level(arguments, ',') {
        let trimmed = argument.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "..." {
            variadic = true;
            continue;
        }
        parameters.push(first_llvm_type(trimmed));
    }
    FunctionSignature {
        result,
        parameters,
        variadic,
    }
}

/// Returns the first top-level LLVM value type from an argument.
fn first_llvm_type(argument: &str) -> String {
    let trimmed = argument.trim_start();
    if trimmed.starts_with("ptr") {
        return "ptr".to_owned();
    }
    let token = trimmed.split_whitespace().next().unwrap_or("?");
    if is_scalar_llvm_type(token) {
        return token.to_owned();
    }
    if let Some(first) = trimmed.chars().next()
        && let Some(close) = matching_type_delimiter(first)
        && let Some(end) = matching_delimiter(trimmed, 0, first, close)
        && let Some(value_type) = trimmed.get(..=end)
    {
        return value_type.split_whitespace().collect();
    }
    "?".to_owned()
}

/// Returns the last scalar LLVM result type before a callee.
fn last_llvm_type(prefix: &str) -> Option<String> {
    prefix
        .split_whitespace()
        .rev()
        .map(|token| token.trim_matches(|character: char| character == ',' || character == ')'))
        .find(|token| is_scalar_llvm_type(token))
        .map(str::to_owned)
}

/// Recognizes scalar and opaque-pointer LLVM types used at ABI boundaries.
fn is_scalar_llvm_type(token: &str) -> bool {
    matches!(
        token,
        "void" | "ptr" | "half" | "bfloat" | "float" | "double" | "fp128" | "x86_fp80"
    ) || token.strip_prefix('i').is_some_and(|width| {
        !width.is_empty() && width.chars().all(|character| character.is_ascii_digit())
    })
}

/// Splits a string only at delimiters outside nested LLVM type/value groups.
fn split_top_level(input: &str, delimiter: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    for (position, character) in input.char_indices() {
        match character {
            '(' | '[' | '{' | '<' => depth = depth.saturating_add(1),
            ')' | ']' | '}' | '>' => depth = depth.saturating_sub(1),
            _ if character == delimiter && depth == 0 => {
                if let Some(part) = input.get(start..position) {
                    parts.push(part);
                }
                start = position.saturating_add(character.len_utf8());
            }
            _ => {}
        }
    }
    if let Some(part) = input.get(start..) {
        parts.push(part);
    }
    parts
}

/// Finds the matching close delimiter for a byte-positioned open delimiter.
fn matching_delimiter(input: &str, open_position: usize, open: char, close: char) -> Option<usize> {
    let tail = input.get(open_position..)?;
    let mut depth = 0usize;
    for (offset, character) in tail.char_indices() {
        if character == open {
            depth = depth.saturating_add(1);
        } else if character == close {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(open_position.saturating_add(offset));
            }
        }
    }
    None
}

/// Maps an aggregate type opener to its closer.
const fn matching_type_delimiter(open: char) -> Option<char> {
    match open {
        '[' => Some(']'),
        '{' => Some('}'),
        '<' => Some('>'),
        _ => None,
    }
}

/// Parses the direct opaque-pointer alias form emitted by the production toolchain.
///
/// # Errors
///
/// Rejects alias expressions that cannot be resolved to one complete symbol instead of
/// treating an address expression as a callable function or dropping it from the graph.
fn parse_alias_definition(line: &str) -> GateResult<Option<(String, String)>> {
    if !line.starts_with('@') {
        return Ok(None);
    }
    let Some((_, definition)) = line.split_once(" = ") else {
        return Ok(None);
    };
    for token in definition.split_whitespace() {
        if token == "alias" {
            let references = symbol_references(line)?;
            let [symbol, target] = references.as_slice() else {
                return Err(GateError::InvalidIr(format!("unmodeled alias: {line}")));
            };
            if definition.rsplit_once(',').map(|(_, target)| target.trim())
                != Some(format!("ptr @{target}").as_str())
            {
                return Err(GateError::InvalidIr(format!("unmodeled alias: {line}")));
            }
            return Ok(Some(((*symbol).to_owned(), (*target).to_owned())));
        }
        if !matches!(
            token,
            "private"
                | "internal"
                | "linkonce"
                | "weak"
                | "linkonce_odr"
                | "weak_odr"
                | "external"
                | "default"
                | "hidden"
                | "protected"
                | "dllimport"
                | "dllexport"
                | "unnamed_addr"
                | "local_unnamed_addr"
                | "dso_local"
                | "dso_preemptable"
        ) {
            return Ok(None);
        }
    }
    Ok(None)
}

/// Borrows each unquoted LLVM symbol reference from one line, in scan order.
///
/// # Errors
///
/// Returns an invalid-IR error if a UTF-8 symbol boundary cannot be advanced.
fn symbol_references(line: &str) -> GateResult<Vec<&str>> {
    let mut symbols = Vec::new();
    let mut remaining = line;
    while let Some(marker_position) = remaining.find('@') {
        let after_marker = remaining
            .get(marker_position.saturating_add(1)..)
            .ok_or_else(|| GateError::InvalidIr("invalid symbol boundary".to_owned()))?;
        let symbol_length = after_marker
            .char_indices()
            .take_while(|(_, character)| is_llvm_symbol_character(*character))
            .map(|(offset, character)| offset.saturating_add(character.len_utf8()))
            .last()
            .unwrap_or(0);
        if symbol_length > 0
            && let Some(symbol) = after_marker.get(..symbol_length)
        {
            symbols.push(symbol);
        }
        let consumed = marker_position
            .saturating_add(1)
            .saturating_add(symbol_length);
        remaining = remaining
            .get(consumed..)
            .ok_or_else(|| GateError::InvalidIr("invalid symbol scan boundary".to_owned()))?;
    }
    Ok(symbols)
}

/// LLVM's unquoted global identifier character set needed by Rust output.
fn is_llvm_symbol_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '$' | '-')
}

/// Recovers a demangled function name comment preceding a definition.
fn function_name_comment(trimmed: &str) -> Option<&str> {
    let comment = trimmed.strip_prefix("; ")?;
    if comment.starts_with("Function Attrs:")
        || comment.starts_with("ModuleID")
        || comment.starts_with("source_filename")
    {
        return None;
    }
    Some(comment)
}

/// Determines whether a definition has externally visible LLVM linkage.
fn definition_is_externally_visible(header: &str) -> bool {
    !header.starts_with("define internal ")
        && !header.starts_with("define private ")
        && !header.starts_with("define linkonce_odr ")
        && !header.starts_with("define available_externally ")
}

/// Classifies forbidden terminal or prohibited-runtime functions.
fn classify_sink(symbol: &str, display: &str) -> Option<Sink> {
    let identity = format!("{display}\n{symbol}").to_ascii_lowercase();
    if identity.contains("kebugcheckex") {
        return Some(Sink::KernelBugcheck);
    }
    if identity.contains("copy_from_slice") || identity.contains("clone_from_slice") {
        return Some(Sink::Copy);
    }
    if identity.contains("core::slice::sort::") || identity.contains("panic_on_ord_violation") {
        return Some(Sink::Sort);
    }
    if identity.contains("panic_bounds_check")
        || identity.contains("slice_start_index_len_fail")
        || identity.contains("slice_end_index_len_fail")
        || identity.contains("slice_index_order_fail")
    {
        return Some(Sink::Bounds);
    }
    if identity.contains("handle_alloc_error")
        || identity.contains("__rust_alloc_error_handler")
        || identity.contains("rust_oom")
    {
        return Some(Sink::OutOfMemory);
    }
    if identity.contains("capacity_overflow") {
        return Some(Sink::CapacityOverflow);
    }
    if identity.contains("future") && identity.contains("poll")
        || identity.contains("async_fn")
        || identity.contains("{async")
    {
        return Some(Sink::AsyncResume);
    }
    if identity.contains("llvm.trap")
        || identity.contains("llvm.ubsantrap")
        || identity.contains("__fastfail")
        || identity == "abort\nabort"
    {
        return Some(Sink::TrapOrAbort);
    }
    if identity.contains("core::panicking::")
        || identity.contains("rust_begin_unwind")
        || identity.contains("unwrap_failed")
        || identity.contains("expect_failed")
        || identity.contains("assert_failed")
        || identity.contains("panic_fmt")
        || identity.contains("begin_panic")
    {
        return Some(Sink::Panic);
    }
    None
}

/// Recognizes operations that could fail inside a publication.
fn is_publication_allocation_sink(symbol: &str, display: &str) -> bool {
    let identity = format!("{display}\n{symbol}").to_ascii_lowercase();
    identity.contains("exallocatepool")
        || identity.contains("ioallocateirp")
        || identity.contains("ioallocatemdl")
        || identity.contains("ioallocateworkitem")
        || identity.contains("mmallocatepagesformdl")
        || identity.contains("mmallocatecontiguousmemory")
        || identity.contains("bcryptopenalgorithmprovider")
        || identity.contains("bcryptcreatehash")
        || identity.contains("bcryptgeneratesymmetrickey")
}

/// Selects callbacks whose IRQL contract permits neither allocation nor blocking.
fn is_nonallocating_callback(display: &str) -> bool {
    display.starts_with("ext4win::irp::lower::lower_request_completed::<")
        || display == IRP_CANCEL_CALLBACK
        || display == OPERATION_TIMER_CALLBACK
        || display == ACTOR_TIMER_CALLBACK
}

/// Recognizes allocation, CNG construction, and blocking wait calls forbidden in callbacks.
fn is_callback_forbidden_sink(symbol: &str, display: &str) -> bool {
    if is_publication_allocation_sink(symbol, display) {
        return true;
    }
    let identity = format!("{display}\n{symbol}").to_ascii_lowercase();
    identity.contains("kewaitforsingleobject")
        || identity.contains("kewaitformultipleobjects")
        || identity.contains("zwwaitforsingleobject")
        || identity.contains("kedelayexecutionthread")
}

/// Returns whether one LLVM instruction directly invokes `target`.
fn instruction_calls(instruction: &str, target: &str) -> bool {
    parse_call_site(instruction)
        .and_then(|site| site.direct_target)
        .is_some_and(|callee| callee == target)
}

/// Selects the status-checked success branch and audits its complete submission control flow.
fn registration_success_calls_driver(body: &[String], registration: usize) -> bool {
    let Some(registration_instruction) = body.get(registration) else {
        return false;
    };
    let Some(registration_status) = assigned_ssa_value(registration_instruction) else {
        return false;
    };
    let Some(comparison) = body.get(registration.saturating_add(1)) else {
        return false;
    };
    let Some(comparison_result) = assigned_ssa_value(comparison) else {
        return false;
    };
    let Some((_, comparison_body)) = comparison.split_once('=') else {
        return false;
    };
    if comparison_body.trim() != format!("icmp slt i32 {registration_status}, 0") {
        return false;
    }
    let Some(branch) = body.get(registration.saturating_add(2)) else {
        return false;
    };
    let Some((_failure, success)) = conditional_branch_targets(branch, comparison_result) else {
        return false;
    };
    let labels: BTreeMap<&str, usize> = body
        .iter()
        .enumerate()
        .filter_map(|(index, instruction)| {
            basic_block_label(instruction).map(|label| (label, index))
        })
        .collect();
    let Some(success_label) = labels.get(success).copied() else {
        return false;
    };
    let mut work = vec![(success_label, 0_u8, false)];
    let mut active = BTreeSet::new();
    let mut finished = BTreeSet::new();
    let mut returned = false;
    while let Some((index, submissions, leaving)) = work.pop() {
        let state = (index, submissions);
        if leaving {
            active.remove(&state);
            finished.insert(state);
            continue;
        }
        if finished.contains(&state) {
            continue;
        }
        // A cycle can indefinitely retain a successfully registered request without submitting
        // or completing the handoff, even when a different branch eventually calls the driver.
        if !active.insert(state) {
            return false;
        }
        let Some(instruction) = body.get(index) else {
            return false;
        };
        work.push((index, submissions, true));
        let mut submissions = submissions;
        if instruction_calls(instruction, "IofCallDriver") {
            submissions = submissions.saturating_add(1);
        }
        if submissions > 1 {
            return false;
        }
        if instruction.starts_with("ret ") {
            if submissions != 1 {
                return false;
            }
            returned = true;
        } else if instruction == "unreachable" {
            // LLVM marks invalid enum representations and other undefined continuations here.
            // These have no defined successor; they cannot supply the required returning path.
        } else if instruction.starts_with("br ") || instruction.starts_with("switch ") {
            let Some(targets) = submission_branch_targets(body, index, &labels) else {
                return false;
            };
            for target in targets {
                work.push((target, submissions, false));
            }
        } else if is_terminator_instruction(instruction) {
            return false;
        } else {
            work.push((index.saturating_add(1), submissions, false));
        }
    }
    returned
}

/// Resolves every explicit branch or switch successor; unmodeled labels fail closed.
fn submission_branch_targets(
    body: &[String],
    index: usize,
    labels: &BTreeMap<&str, usize>,
) -> Option<Vec<usize>> {
    let first = body.get(index)?;
    let instruction = if first.starts_with("switch ") {
        let tail = body.get(index..)?;
        let end = tail.iter().position(|line| line.contains(']'))?;
        tail.get(..=end)?.join(" ")
    } else {
        first.clone()
    };
    let targets: Option<Vec<usize>> = instruction
        .split("label %")
        .skip(1)
        .map(|target| {
            let label = target.split([',', ']', ' ', '\t']).next()?;
            labels.get(label).copied()
        })
        .collect();
    targets.filter(|targets| !targets.is_empty())
}

/// Extracts an SSA assignment name, including its leading percent sign.
fn assigned_ssa_value(instruction: &str) -> Option<&str> {
    let (assignment, _value) = instruction.split_once('=')?;
    let assignment = assignment.trim();
    assignment.starts_with('%').then_some(assignment)
}

/// Extracts the true and false labels from one conditional branch on `condition`.
fn conditional_branch_targets<'line>(
    instruction: &'line str,
    condition: &str,
) -> Option<(&'line str, &'line str)> {
    let prefix = format!("br i1 {condition}, label %");
    let targets = instruction.strip_prefix(&prefix)?;
    let (true_target, false_target) = targets.split_once(", label %")?;
    let false_target = false_target
        .split_once(',')
        .map_or(false_target, |(label, _)| label);
    Some((true_target.trim(), false_target.trim()))
}

/// Extracts a basic-block label without its LLVM predecessor comment.
fn basic_block_label(instruction: &str) -> Option<&str> {
    let (label, _suffix) = instruction.split_once(':')?;
    let label = label.trim();
    (!label.is_empty() && !label.chars().any(char::is_whitespace)).then_some(label)
}

/// Recognizes terminators, including instructions assigning their result to an SSA value.
fn is_terminator_instruction(instruction: &str) -> bool {
    let instruction = instruction
        .split_once('=')
        .map_or(instruction, |(_, value)| value.trim());
    [
        "ret ",
        "br ",
        "switch ",
        "indirectbr ",
        "invoke ",
        "resume ",
        "unreachable",
        "callbr ",
        "catchswitch ",
        "catchret ",
        "cleanupret ",
    ]
    .iter()
    .any(|prefix| instruction.starts_with(prefix))
}

/// Returns whether the selected shortest path already crossed a forbidden sink.
fn predecessor_contains_forbidden_sink(
    symbol: &str,
    predecessors: &BTreeMap<String, Option<String>>,
    functions: &BTreeMap<String, Function>,
) -> bool {
    let mut current = predecessors.get(symbol).and_then(Option::as_deref);
    let mut remaining = predecessors.len();
    while let Some(predecessor) = current {
        if remaining == 0 {
            return true;
        }
        remaining = remaining.saturating_sub(1);
        let Some(function) = functions.get(predecessor) else {
            return true;
        };
        if classify_sink(predecessor, &function.display).is_some() {
            return true;
        }
        current = predecessors.get(predecessor).and_then(Option::as_deref);
    }
    false
}

/// Checks the exact immediate caller of the kernel bugcheck import.
fn bugcheck_predecessor_is_allowed(
    bugcheck: &str,
    predecessors: &BTreeMap<String, Option<String>>,
    functions: &BTreeMap<String, Function>,
) -> bool {
    let Some(Some(caller)) = predecessors.get(bugcheck) else {
        return false;
    };
    let Some(function) = functions.get(caller) else {
        return false;
    };
    FATAL_BUGCHECK_ALLOWLIST.contains(&function.display.as_str())
}

/// Reconstructs a root-to-node path without unchecked indexing.
///
/// # Errors
///
/// Returns an invalid-IR error when the predecessor graph has a missing node or
/// a cycle.
fn display_path<Symbol: Borrow<str> + Deref<Target = str> + Ord>(
    terminal: &str,
    predecessors: &BTreeMap<Symbol, Option<Symbol>>,
    functions: &BTreeMap<String, Function>,
) -> GateResult<Vec<String>> {
    let mut reversed = Vec::new();
    let mut current = Some(terminal);
    let mut remaining = predecessors.len().saturating_add(1);
    while let Some(symbol) = current {
        if remaining == 0 {
            return Err(GateError::InvalidIr(
                "predecessor graph contains a cycle".to_owned(),
            ));
        }
        remaining = remaining.saturating_sub(1);
        let function = functions.get(symbol).ok_or_else(|| {
            GateError::InvalidIr(format!("path symbol {symbol} has no function node"))
        })?;
        reversed.push(function.display.clone());
        current = predecessors
            .get(symbol)
            .ok_or_else(|| GateError::InvalidIr(format!("path predecessor missing for {symbol}")))?
            .as_deref();
    }
    let mut lower = 0_usize;
    let mut upper = reversed.len();
    while lower < upper {
        upper = upper
            .checked_sub(1)
            .ok_or_else(|| GateError::InvalidIr("path reversal index underflowed".to_owned()))?;
        if lower >= upper {
            break;
        }
        let (lower_values, upper_values) = reversed
            .split_at_mut_checked(upper)
            .ok_or_else(|| GateError::InvalidIr("path reversal split is invalid".to_owned()))?;
        let lower_value = lower_values.get_mut(lower).ok_or_else(|| {
            GateError::InvalidIr("path reversal lower index is invalid".to_owned())
        })?;
        let upper_value = upper_values.first_mut().ok_or_else(|| {
            GateError::InvalidIr("path reversal upper index is invalid".to_owned())
        })?;
        core::mem::swap(lower_value, upper_value);
        lower = lower
            .checked_add(1)
            .ok_or_else(|| GateError::InvalidIr("path reversal index overflowed".to_owned()))?;
    }
    Ok(reversed)
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
mod tests {
    use super::{
        AnalysisReport, GateError, IRP_CANCEL_CALLBACK, IrModule, LinkMap, PUBLICATION_ROOTS,
        PeImage, Sink, classify_sink, sole_artifact_identity,
    };
    use artifact_identity::{ArtifactIdentity, BuildIdentity, RECORD_LENGTH};

    /// Encodes one fixture production identity as its embedded record.
    ///
    /// # Errors
    /// Maps a rejected identity to `GateError::InvalidArtifact`, retaining the parse diagnostic.
    fn identity_record(digits: &[u8]) -> Result<[u8; RECORD_LENGTH], GateError> {
        let identity = ArtifactIdentity::parse(digits)
            .map_err(|error| GateError::InvalidArtifact(error.to_string()))?;
        Ok(BuildIdentity::Production(identity).record())
    }

    /// Builds a minimal driver-shaped LLVM fixture that activates every release contract audit.
    fn release_contract_fixture(
        submit_body: &str,
        completion_return: &str,
        publish_body: &str,
    ) -> String {
        format!(
            "; root\n\
             define void @DriverEntry() {{\n  call void @submit()\n  call void @publish()\n  call void @commit()\n  ret void\n}}\n\
             ; submit\n\
             define internal void @submit() {{\n{submit_body}\n}}\n\
             ; ext4win::irp::lower::lower_request_completed::<fixture>\n\
             define internal i32 @complete(ptr %device, ptr %irp, ptr %context) {{\n  {completion_return}\n}}\n\
             ; ext4win::irp::cancel::irp_cancelled\n\
             define internal void @cancel(ptr %device, ptr %irp) {{\n  ret void\n}}\n\
             ; ext4win::irp::reactor::timers::operation_timer_dpc\n\
             define internal void @operation_timer(ptr %dpc, ptr %context, ptr %arg1, ptr %arg2) {{\n  ret void\n}}\n\
             ; ext4win::irp::reactor::timers::actor_timer_dpc\n\
             define internal void @actor_timer(ptr %dpc, ptr %context, ptr %arg1, ptr %arg2) {{\n  ret void\n}}\n\
             ; <ext4win::state::volume::MountedVolumeAccess>::publish_accepted\n\
             define internal void @publish() {{\n{publish_body}\n  ret void\n}}\n\
             ; <ext4win::state::volume::MountedVolumeAccess>::publish_commit\n\
             define internal void @commit() {{\n  ret void\n}}\n\
             declare i32 @IoSetCompletionRoutineEx(ptr, ptr, ptr, ptr, i8, i8, i8)\n\
             declare i32 @IofCallDriver(ptr, ptr)\n\
             declare ptr @ExAllocatePool2(i64, i64, i32)\n\
             declare ptr @IoAllocateIrp(i8, i8)\n"
        )
    }

    /// Emits the exact registration-failure/success split accepted by the release contract.
    fn successful_lower_submission() -> &'static str {
        "  %registered = call i32 @IoSetCompletionRoutineEx(ptr null, ptr null, ptr @complete, ptr null, i8 1, i8 1, i8 1)\n\
           %failed = icmp slt i32 %registered, 0\n\
           br i1 %failed, label %registration_failed, label %registration_succeeded\n\
         registration_failed:\n\
           ret void\n\
         registration_succeeded:\n\
           %submitted = call i32 @IofCallDriver(ptr null, ptr null)\n\
           ret void"
    }

    /// Emits a malformed success branch that returns without submitting the registered request.
    fn missing_lower_submission() -> &'static str {
        "  %registered = call i32 @IoSetCompletionRoutineEx(ptr null, ptr null, ptr @complete, ptr null, i8 1, i8 1, i8 1)\n\
           %failed = icmp slt i32 %registered, 0\n\
           br i1 %failed, label %registration_failed, label %registration_succeeded\n\
         registration_failed:\n\
           ret void\n\
         registration_succeeded:\n\
           ret void"
    }

    /// Emits one textual submit call that remains bypassable from the registration-success block.
    fn bypassable_lower_submission() -> &'static str {
        "  %registered = call i32 @IoSetCompletionRoutineEx(ptr null, ptr null, ptr @complete, ptr null, i8 1, i8 1, i8 1)\n\
           %failed = icmp slt i32 %registered, 0\n\
           br i1 %failed, label %registration_failed, label %registration_succeeded\n\
         registration_failed:\n\
           ret void\n\
         registration_succeeded:\n\
           br i1 true, label %submit, label %escape\n\
         submit:\n\
           %submitted = call i32 @IofCallDriver(ptr null, ptr null)\n\
           ret void\n\
         escape:\n\
           ret void"
    }

    /// A private heterogeneous callback table, including one alias and repeated registrations.
    pub(super) const TYPED_DISPATCH_FIXTURE: &str = r"
@alpha_alias = internal alias i32 (i32), ptr @alpha
@callbacks = private constant [7 x ptr] [ptr @zeta, ptr @alpha_alias, ptr @wide, ptr @alpha, ptr @foreign_option, ptr @zeta, ptr @wide]
declare i32 @foreign_option(i32)

define i32 @DriverEntry(ptr %selected) {
entry:
  %value = call i32 %selected(i32 7)
  ret i32 %value
}
define internal i32 @zeta(i32 %value) {
entry:
  ret i32 %value
}
define internal i32 @alpha(i32 %value) {
entry:
  ret i32 %value
}
define internal i64 @wide(i64 %value) {
entry:
  ret i64 %value
}
define internal i32 @direct_only(i32 %value) {
entry:
  ret i32 %value
}
; <ext4win::state::volume::MountedVolumeAccess>::publish_accepted
define internal i64 @publish(ptr %selected) {
entry:
  %value = call i64 %selected(i64 23)
  ret i64 %value
}
; <ext4win::state::volume::MountedVolumeAccess>::publish_commit
define internal void @commit() {
entry:
  ret void
}
define internal i16 @detached_scope(ptr %external) {
entry:
  %value = call i16 %external(i16 3)
  ret i16 %value
}";

    /// Expands exact typed candidates and keeps a detached call out of the root reports.
    #[test]
    fn typed_address_groups_preserve_root_and_publication_scope() -> Result<(), GateError> {
        let mut module = IrModule::parse(TYPED_DISPATCH_FIXTURE)?;
        let report = module.analyze_root_reachability()?;
        require(
            report.function_count == 9
                && report.address_taken_count == 4
                && report.reachable_count == 4
                && report.violations.is_empty(),
            "typed group changed production reachability or included a detached call",
        )?;
        let root = module.functions.get("DriverEntry");
        let publish = module.functions.get("publish");
        require(
            root.is_some_and(|f| {
                f.edges
                    .iter()
                    .map(String::as_str)
                    .eq(["alpha", "foreign_option", "zeta"])
            }) && publish.is_some_and(|f| f.edges.iter().map(String::as_str).eq(["wide"])),
            "aliased duplicates or unrelated signatures changed ordered destinations",
        )?;
        let unresolved = module.unresolved_indirect_calls();
        require(
            unresolved.len() == 1
                && unresolved.get("detached_scope").is_some_and(|calls| {
                    matches!(calls.as_slice(), [call] if call.callee == "external"
                        && call.signature.to_string() == "i16(i16)")
                }),
            "typed compatibility changed unresolved-call scope",
        )?;
        let mut publication = Vec::new();
        module.audit_publications(&mut publication)?;
        require(
            publication.is_empty(),
            "publication acquired an unrelated finding",
        )?;
        Ok(())
    }

    /// Parses and runs only the reusable production-root graph analysis for focused fixtures.
    ///
    /// # Errors
    ///
    /// Returns the parser or graph-analysis failure for `fixture`.
    fn analyze_root_fixture(fixture: &str) -> Result<AnalysisReport, super::GateError> {
        let mut module = IrModule::parse(fixture)?;
        module.analyze_root_reachability()
    }

    /// Converts a failed test invariant into the analyzer's structured error.
    ///
    /// # Errors
    ///
    /// Returns an invalid-IR error when `condition` is false.
    fn require(condition: bool, detail: &'static str) -> Result<(), super::GateError> {
        if condition {
            Ok(())
        } else {
            Err(super::GateError::InvalidIr(detail.to_owned()))
        }
    }

    /// Produces a minimal MSVC map containing every production symbol required by the gate.
    fn link_map_fixture(
        timestamp: u32,
        image_base: u64,
        driver_entry: u64,
        artifact_identity: u64,
    ) -> String {
        format!(
            " ext4win\n Timestamp is {timestamp:08x} (fixture)\n\
             Preferred load address is {image_base:016x}\n\
             0001:00001000 DriverEntry {driver_entry:016x} f ext4win.o\n\
             0002:00000000 EXT4WIN_PRODUCTION_ARTIFACT_ID {artifact_identity:016x} f ext4win.o\n\
             0001:00001000 irp_cancelled {driver_entry:016x} f ext4win.o\n\
             0001:00001000 operation_timer_dpc {driver_entry:016x} f ext4win.o\n\
             0001:00001000 actor_timer_dpc {driver_entry:016x} f ext4win.o\n\
             0001:00001000 lower_request_completed {driver_entry:016x} f ext4win.o\n\
             0001:00001000 publish_accepted {driver_entry:016x} f ext4win.o\n\
             0001:00001000 publish_commit {driver_entry:016x} f ext4win.o\n\
             0001:00001000 IoSetCompletionRoutineEx {driver_entry:016x} f ext4win.o\n\
             0001:00001000 IofCallDriver {driver_entry:016x} f ext4win.o\n\
             0001:00001000 wdk_sys_IoSetCancelRoutine {driver_entry:016x} f ext4win.o\n\
             0001:00001000 wdk_sys_IoCompleteRequest {driver_entry:016x} f ext4win.o\n\
             0001:00001000 wdk_sys_IoGetNextIrpStackLocation {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_create {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_bind_node_owner {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_bind_volume_owner {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_decode_owner {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_section_objects {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_get_sizes {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_commit_publication {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_set_namespace_query_fallback {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_destroy {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_paging_begin {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_paging_complete_transfer {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_mark_paging_file {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_paging_is_special {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_paging_query_prefix {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_paging_retire_owner {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_paging_file_dispatch {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_cache_map_initialize {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_cc_copy_read {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_cc_copy_write {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_prepare_mdl_completion {driver_entry:016x} f ext4win.o\n\
             0001:00001000 wdk_sys_cc_complete_mdl_write {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_cc_flush {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_cc_purge_sections {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_cache_uninitialize {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_oplock_fsctrl {driver_entry:016x} f ext4win.o\n\
             0001:00001000 FsRtlOplockFsctrlEx {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_check_oplock {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_stream_backout_atomic_oplock {driver_entry:016x} f ext4win.o\n\
             0001:00001000 FsRtlCheckOplockEx {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_fast_io_dispatch {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_fast_io_read {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_fast_io_write {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_fast_io_query_basic_info {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_fast_io_query_standard_info {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_fast_io_query_network_open_info {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_trace_register {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_trace_write {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_trace_unregister {driver_entry:016x} f ext4win.o\n\
             0001:00001000 IoCheckEaBufferValidity {driver_entry:016x} f ext4win.o\n\
             0001:00001000 FsRtlUpdateDiskCounters {driver_entry:016x} f ext4win.o\n\
             0001:00001000 PsUpdateDiskCounters {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_observe_disk_origin {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_account_process_io {driver_entry:016x} f ext4win.o\n\
             0001:00001000 PsIsDiskCountersEnabled {driver_entry:016x} f ext4win.o\n\
             0001:00001000 CcSetAdditionalCacheAttributesEx {driver_entry:016x} f ext4win.o\n\
             0001:00001000 FsRtlNotifyVolumeEvent {driver_entry:016x} f ext4win.o\n\
             0001:00001000 FsRtlInitializeTunnelCache {driver_entry:016x} f ext4win.o\n\
             0001:00001000 IoVerifyVolume {driver_entry:016x} f ext4win.o\n\
             0001:00001000 FsRtlAddToTunnelCache {driver_entry:016x} f ext4win.o\n\
             0001:00001000 FsRtlFindInTunnelCache {driver_entry:016x} f ext4win.o\n\
             0001:00001000 FsRtlDeleteTunnelCache {driver_entry:016x} f ext4win.o\n\
             0001:00001000 FsRtlDeleteKeyFromTunnelCache {driver_entry:016x} f ext4win.o\n\
             0001:00001000 FsRtlValidateReparsePointBuffer {driver_entry:016x} f ext4win.o\n\
             0001:00001000 RtlCreateAcl {driver_entry:016x} f ext4win.o\n\
             0001:00001000 RtlAddAce {driver_entry:016x} f ext4win.o\n\
             0001:00001000 RtlCreateSecurityDescriptor {driver_entry:016x} f ext4win.o\n\
             0001:00001000 RtlAbsoluteToSelfRelativeSD {driver_entry:016x} f ext4win.o\n\
             0001:00001000 EtwRegister {driver_entry:016x} f ext4win.o\n\
             0001:00001000 EtwEventEnabled {driver_entry:016x} f ext4win.o\n\
             0001:00001000 EtwWrite {driver_entry:016x} f ext4win.o\n\
             0001:00001000 EtwUnregister {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_query_volume_partition {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_read_volume_prefix {driver_entry:016x} f ext4win.o\n\
             0001:00001000 publish_volume_interface {driver_entry:016x} f ext4win.o\n\
             0001:00001000 assign_volume_drive_letter {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_mount_next_drive_letter {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_mount_create_drive_link {driver_entry:016x} f ext4win.o\n\
             0001:00001000 IoRegisterDeviceInterface {driver_entry:016x} f ext4win.o\n\
             0001:00001000 IoSetDeviceInterfaceState {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_discovery_channel_create {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_discovery_channel_close {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_discovery_channel_idle {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ext4win_discovery_channel_destroy {driver_entry:016x} f ext4win.o\n\
             0001:00001000 raw_volume {driver_entry:016x} f ext4win.o\n\
             0001:00001000 FsRtlGetSectorSizeInformation {driver_entry:016x} f ext4win.o\n\
             0001:00001000 ObfReferenceObject {driver_entry:016x} f ext4win.o\n\
             0001:00001000 passive_work_item {driver_entry:016x} f ext4win.o\n\
"
        )
    }

    /// Writes one byte range without unchecked indexing or slice-copy panics.
    ///
    /// # Errors
    ///
    /// Returns an artifact error when the fixture range is not representable or exceeds the image.
    fn write_bytes(destination: &mut [u8], offset: usize, value: &[u8]) -> Result<(), GateError> {
        let end = offset.checked_add(value.len()).ok_or_else(|| {
            GateError::InvalidArtifact("fixture write offset overflowed".to_owned())
        })?;
        let output = destination.get_mut(offset..end).ok_or_else(|| {
            GateError::InvalidArtifact("fixture write exceeded the PE image".to_owned())
        })?;
        for (output_byte, value_byte) in output.iter_mut().zip(value) {
            *output_byte = *value_byte;
        }
        Ok(())
    }

    /// Produces a minimal AMD64 native PE candidate with an optional certificate table.
    ///
    /// # Errors
    ///
    /// Returns an artifact error if a fixture field cannot be placed in its fixed image buffer.
    fn pe_fixture(has_certificate: bool) -> Result<Vec<u8>, GateError> {
        let mut image = vec![0_u8; 0x380];
        write_bytes(&mut image, 0, b"MZ")?;
        write_bytes(&mut image, 0x3c, &0x80_u32.to_le_bytes())?;
        write_bytes(&mut image, 0x80, b"PE\0\0")?;
        write_bytes(&mut image, 0x84, &0x8664_u16.to_le_bytes())?;
        write_bytes(&mut image, 0x86, &1_u16.to_le_bytes())?;
        write_bytes(&mut image, 0x88, &0x1234_5678_u32.to_le_bytes())?;
        write_bytes(&mut image, 0x94, &0x00f0_u16.to_le_bytes())?;
        write_bytes(&mut image, 0x98, &0x020b_u16.to_le_bytes())?;
        write_bytes(&mut image, 0xa8, &0x1000_u32.to_le_bytes())?;
        write_bytes(&mut image, 0xb0, &0x0000_0001_8000_0000_u64.to_le_bytes())?;
        write_bytes(&mut image, 0xdc, &1_u16.to_le_bytes())?;
        write_bytes(&mut image, 0x190, &0x100_u32.to_le_bytes())?;
        write_bytes(&mut image, 0x194, &0x2000_u32.to_le_bytes())?;
        write_bytes(&mut image, 0x198, &0x100_u32.to_le_bytes())?;
        write_bytes(&mut image, 0x19c, &0x200_u32.to_le_bytes())?;
        write_bytes(
            &mut image,
            0x200,
            &identity_record(b"0123456789abcdef0123456789abcdef")?,
        )?;
        if has_certificate {
            write_bytes(&mut image, 0x128, &0x300_u32.to_le_bytes())?;
            write_bytes(&mut image, 0x12c, &0x40_u32.to_le_bytes())?;
            write_bytes(&mut image, 0x300, &0x20_u32.to_le_bytes())?;
            write_bytes(&mut image, 0x304, &0x0200_u16.to_le_bytes())?;
            write_bytes(&mut image, 0x306, &0x0002_u16.to_le_bytes())?;
            write_bytes(&mut image, 0x308, b"certificate-table-fixture")?;
        }
        Ok(image)
    }

    /// The build identity must be unique, hexadecimal, and non-sentinel in every artifact.
    #[test]
    fn artifact_identity_is_fail_closed() -> Result<(), GateError> {
        let valid = identity_record(b"0123456789abcdef0123456789abcdef")?;
        let parsed = sole_artifact_identity(&valid, "fixture")?;
        require(
            parsed.to_string() == "0123456789abcdef0123456789abcdef",
            "valid artifact identity was not recovered",
        )?;

        require(
            sole_artifact_identity(&BuildIdentity::Unverified.record(), "fixture").is_err(),
            "unverified artifact identity was accepted",
        )?;

        let ambiguous = [
            valid.as_slice(),
            b"\n",
            &identity_record(b"fedcba9876543210fedcba9876543210")?,
        ]
        .concat();
        require(
            sole_artifact_identity(&ambiguous, "fixture").is_err(),
            "ambiguous artifact identities were accepted",
        )
    }

    /// Header text and conflicting addresses cannot establish production bindings.
    #[test]
    fn map_requires_linked_evidence() -> Result<(), GateError> {
        let map = link_map_fixture(1, 0x0001_8000_0000, 0x0001_8000_1000, 0x0001_8000_2000);
        let comment = map.replace("0001:00001000 irp_cancelled", "comment irp_cancelled");
        require(
            LinkMap::parse(&comment).is_err(),
            "accepted text outside the symbol table",
        )?;
        let conflict = format!("{map}0001:00002000 DriverEntry 0000000180002000");
        require(
            LinkMap::parse(&conflict).is_err(),
            "accepted ambiguous DriverEntry",
        )
    }

    /// Map timestamp, image base, `DriverEntry`, and marker address must identify the signed PE.
    #[test]
    fn link_map_is_bound_to_signed_pe() -> Result<(), GateError> {
        let image_bytes = pe_fixture(true)?;
        let image = PeImage::parse(&image_bytes)?;
        let identity = sole_artifact_identity(
            &identity_record(b"0123456789abcdef0123456789abcdef")?,
            "fixture",
        )?;
        let matching = LinkMap::parse(&link_map_fixture(
            0x1234_5678,
            0x0000_0001_8000_0000,
            0x0000_0001_8000_1000,
            0x0000_0001_8000_2000,
        ))?;
        matching.verify_image(&image, &image_bytes, &identity)?;

        let mismatched = LinkMap::parse(&link_map_fixture(
            0x1234_5678,
            0x0000_0001_8000_0000,
            0x0000_0001_8000_2000,
            0x0000_0001_8000_2000,
        ))?;
        require(
            mismatched
                .verify_image(&image, &image_bytes, &identity)
                .is_err(),
            "mismatched DriverEntry address was accepted",
        )?;

        let marker_mismatch = LinkMap::parse(&link_map_fixture(
            0x1234_5678,
            0x0000_0001_8000_0000,
            0x0000_0001_8000_1000,
            0x0000_0001_8000_2008,
        ))?;
        require(
            marker_mismatch
                .verify_image(&image, &image_bytes, &identity)
                .is_err(),
            "map artifact-symbol address not pointing at the marker was accepted",
        )?;

        let mut mismatched_marker_bytes = image_bytes.clone();
        write_bytes(
            &mut mismatched_marker_bytes,
            0x200,
            &identity_record(b"fedcba9876543210fedcba9876543210")?,
        )?;
        let mismatched_marker_image = PeImage::parse(&mismatched_marker_bytes)?;
        require(
            matching
                .verify_image(
                    &mismatched_marker_image,
                    &mismatched_marker_bytes,
                    &identity,
                )
                .is_err(),
            "map-addressed marker with a different identity was accepted",
        )
    }

    /// The final map must retain every production callback and protocol boundary.
    #[test]
    fn link_map_requires_production_roots() -> Result<(), GateError> {
        let map = link_map_fixture(
            0x1234_5678,
            0x0000_0001_8000_0000,
            0x0000_0001_8000_1000,
            0x0000_0001_8000_2000,
        );
        for symbol in ["lower_request_completed", "ext4win_discovery_channel_close"] {
            require(
                LinkMap::parse(&map.replace(symbol, "missing_required_boundary")).is_err(),
                "link map without a required production boundary was accepted",
            )?;
        }
        Ok(())
    }

    /// A native PE without an embedded Authenticode certificate table is not a production input.
    #[test]
    fn unsigned_pe_is_rejected() -> Result<(), GateError> {
        require(
            PeImage::parse(&pe_fixture(false)?).is_err(),
            "PE without certificate table was accepted",
        )
    }

    /// Emitted operation execution cannot reenter itself directly, through another phase, or an alias.
    #[test]
    fn operation_stack_rejects_recursive_execution() -> Result<(), GateError> {
        for (display, target, helpers) in [
            (
                "<ext4_core::volume::mount::MountOperation>::advance",
                "operation",
                "",
            ),
            (
                "<ext4_core::volume::mount::probe::MountProbeOperation>::advance",
                "operation",
                "",
            ),
            (
                "<ext4_core::volume::operation::EpochReadOperation>::run",
                "phase",
                "define internal void @phase() {\n  call void @operation()\n  ret void\n}\n",
            ),
            (
                "<ext4win::request::operation::directory::DirectoryRequestOperation as ext4win::irp::reactor::MountedVolumeOperation>::advance_mounted",
                "phase",
                "define internal void @phase() {\n  call void @operation()\n  ret void\n}\n",
            ),
            (
                "<ext4win::request::operation::read::ReadRequestOperation as ext4win::irp::reactor::MountedVolumeOperation>::advance_mounted",
                "phase",
                "define internal void @phase() {\n  call void @operation()\n  ret void\n}\n",
            ),
            (
                "<ext4win::request::operation::mdl::MdlOperation as ext4win::irp::reactor::MountedVolumeOperation>::advance_mounted",
                "operation",
                "",
            ),
            (
                "<ext4win::request::operation::mutation::MutationRequestOperation>::prepare_commit",
                "alias",
                "@alias = internal alias void (), ptr @phase\n\
                 define internal void @phase() {\n  call void @operation()\n  ret void\n}\n",
            ),
        ] {
            let fixture = format!(
                "define void @DriverEntry() {{\n  call void @operation()\n  ret void\n}}\n\
                 ; {display}\n\
                 define internal void @operation() {{\n  call void @{target}()\n  ret void\n}}\n\
                 {helpers}"
            );
            let module = IrModule::parse(&fixture)?;
            let mut violations = Vec::new();
            module.audit_operation_stack(&mut violations)?;
            require(
                violations.len() == 1
                    && violations.first().is_some_and(|violation| {
                        violation.category == "recursive operation execution"
                            && violation.path.len() >= 2
                            && violation.path.first() == violation.path.last()
                    }),
                "operation recursion did not report its complete cycle",
            )?;
        }
        Ok(())
    }

    /// Internal control-flow loops and recursive callees do not nest operation execution.
    #[test]
    fn operation_stack_accepts_iteration_and_library_recursion() -> Result<(), GateError> {
        let module = IrModule::parse(
            "define void @DriverEntry() {\n  call void @operation()\n  ret void\n}\n\
             ; <ext4win::request::operation::mutation::MutationRequestOperation>::reserve_mutation\n\
             define internal void @operation() {\n  br label %step\n\
             step:\n  call void @library()\n  br i1 true, label %step, label %done\n\
             done:\n  ret void\n}\n\
             define internal void @library() {\n  call void @library()\n  ret void\n}\n",
        )?;
        let mut violations = Vec::new();
        module.audit_operation_stack(&mut violations)?;
        require(
            violations.is_empty(),
            "nonrecursive operation execution was rejected",
        )
    }

    /// Acyclic phase nesting still retains both preparation frames.
    #[test]
    fn preparation_returns_to_its_executor() -> Result<(), GateError> {
        for (dispatch, prepare) in [
            (
                "<ext4win::request::operation::mutation::MutationRequestOperation>::advance_event",
                "<ext4win::request::operation::mutation::MutationRequestOperation>::prepare_commit",
            ),
            (
                "<ext4_core::volume::mount::MountOperation>::drive_step",
                "<ext4_core::volume::mount::MountOperation>::prepare_deltas",
            ),
            (
                "<ext4_core::volume::mount::MountOperation>::drive_step",
                "<ext4_core::volume::mount::MountOperation>::prepare_marker",
            ),
            (
                "<ext4_core::volume::mount::MountOperation>::drive_step",
                "<ext4_core::volume::mount::MountOperation>::publish_mount",
            ),
            (
                "<ext4win::request::file_info::set::PreparedRenameMutation>::prepare::<pass>",
                "<ext4win::request::file_info::set::PreparedRenameMutation>::apply",
            ),
        ] {
            let module = IrModule::parse(&format!(
                "define void @DriverEntry() {{\n  call void @dispatch()\n  ret void\n}}\n\
                 ; {dispatch}\n\
                 define internal void @dispatch() {{\n  call void @prepare()\n  ret void\n}}\n\
                 ; {prepare}\n\
                 define internal void @prepare() {{\n  ret void\n}}\n",
            ))?;
            let mut violations = Vec::new();
            module.audit_operation_stack(&mut violations)?;
            require(
                violations.len() == 1
                    && violations.first().is_some_and(|violation| {
                        violation.category == "nested operation execution phases"
                            && violation.path == [dispatch, prepare]
                    }),
                "nested operation preparation was accepted",
            )?;
        }
        Ok(())
    }

    /// Unreachable language-item sinks must not fail the production graph.
    #[test]
    fn unreachable_panic_is_allowed() -> Result<(), super::GateError> {
        let report = analyze_root_fixture(
            "; root\ndefine void @DriverEntry() {\n  ret void\n}\n\
             ; core::panicking::panic_fmt\ndefine internal void @panic_sink() {\n  ret void\n}\n",
        )?;
        require(
            report.violations.is_empty(),
            "unreachable panic was reported",
        )
    }

    /// A direct reachable panic reports the full root path.
    #[test]
    fn reachable_panic_reports_path() -> Result<(), super::GateError> {
        let report = analyze_root_fixture(
            "; root\ndefine void @DriverEntry() {\n  call void @work()\n  ret void\n}\n\
             ; work\ndefine internal void @work() {\n  call void @panic_sink()\n  ret void\n}\n\
             ; core::panicking::panic_fmt\ndefine internal void @panic_sink() {\n  ret void\n}\n",
        )?;
        let Some(violation) = report.violations.first() else {
            return Err(super::GateError::InvalidIr(
                "expected a reachable panic violation".to_owned(),
            ));
        };
        require(
            violation.path.join(" -> ") == "root -> work -> core::panicking::panic_fmt",
            "reachable panic path differed",
        )
    }

    /// Ordinary symbol references keep lexical order and aliases become owned graph entries.
    #[test]
    fn ordinary_alias_references_preserve_order_and_owned_graph() -> Result<(), GateError> {
        let line =
            r#"  call void @callee(ptr @alias.name-$0, ptr @"quoted slot", ptr @alias.name-$0)"#;
        require(
            super::symbol_references(line)? == ["callee", "alias.name-$0", "alias.name-$0"],
            "unquoted reference order or spelling differed",
        )?;

        let source = String::from(
            "@alias.name-$0 = internal alias void (), ptr @leaf_name\n\
             @slot = internal constant ptr @alias.name-$0\n\
             define void @DriverEntry() {\n  call void @alias.name-$0()\n  ret void\n}\n\
             define internal void @leaf_name() {\n  ret void\n}\n",
        );
        let mut module = IrModule::parse(&source)?;
        drop(source);
        let entry = module
            .functions
            .get(super::DRIVER_ENTRY)
            .ok_or_else(|| GateError::InvalidIr("ordinary entry missing".to_owned()))?;
        require(
            module.aliases.get("alias.name-$0").map(String::as_str) == Some("leaf_name")
                && entry
                    .direct_calls
                    .iter()
                    .map(String::as_str)
                    .eq(["leaf_name"])
                && entry.edges.contains("leaf_name")
                && module.address_taken.contains("leaf_name"),
            "ordinary alias did not preserve the owned graph",
        )?;
        let report = module.analyze_root_reachability()?;
        require(
            report.function_count == 2
                && report.reachable_count == 2
                && report.address_taken_count == 1
                && report.violations.is_empty(),
            "ordinary alias changed the reachability report",
        )
    }

    /// Release audits follow direct aliases all the way to forbidden execution.
    #[test]
    fn release_audits_follow_alias_chains() -> Result<(), GateError> {
        let mut fixture = release_contract_fixture(
            successful_lower_submission(),
            "ret i32 -1073741802",
            "  call void @first()",
        );
        fixture.push_str(
            "\n@first = internal alias void (), ptr @second\n\
             @second = internal alias void (), ptr @hidden\n\
             define internal void @hidden() {\n  call void @llvm.trap()\n  unreachable\n}\n\
             declare void @llvm.trap()\n",
        );
        let report = IrModule::parse(&fixture)?.analyze_release()?;
        require(
            report
                .violations
                .iter()
                .any(|violation| violation.category == Sink::TrapOrAbort.category()),
            "release audit missed an aliased trap",
        )
    }

    /// Alias addresses participate in exported roots and typed indirect expansion.
    #[test]
    fn alias_addresses_reach_callbacks() -> Result<(), GateError> {
        for binding in ["internal", ""] {
            let fixture = format!(
                "@callback_alias = {binding} alias void (), ptr @callback\n\
                 define void @DriverEntry(ptr %slot, ptr %indirect) {{\n\
                   store ptr @callback_alias, ptr %slot\n\
                   call void %indirect()\n  ret void\n}}\n\
                 define internal void @callback() {{\n  call void @llvm.trap()\n  unreachable\n}}\n\
                 declare void @llvm.trap()\n",
            );
            let report = analyze_root_fixture(&fixture)?;
            require(
                report.violations.len() == 1
                    && report
                        .violations
                        .iter()
                        .all(|violation| violation.category == Sink::TrapOrAbort.category()),
                "alias callback address did not resolve to its concrete signature and body",
            )?;
        }
        Ok(())
    }

    /// An exported alias roots its internal body even without an in-module caller.
    #[test]
    fn exported_alias_roots_its_internal_function() -> Result<(), GateError> {
        let report = analyze_root_fixture(
            "@exported = alias void (), ptr @hidden\n\
             @DriverEntry = alias void (), ptr @entry\n\
             define internal void @entry() {\n  ret void\n}\n\
             define internal void @hidden() {\n  call void @llvm.trap()\n  unreachable\n}\n\
             declare void @llvm.trap()\n",
        )?;
        require(
            report.violations.len() == 1,
            "exported alias failed to root its internal function",
        )
    }

    /// Unresolved callable symbols and unsupported alias expressions cannot lose graph edges.
    #[test]
    fn callable_symbols_require_resolved_functions() -> Result<(), GateError> {
        for aliases in [
            "@callee = internal alias void (), ptr @missing\n",
            "@callee = internal alias void (), ptr @other\n@other = internal alias void (), ptr @callee\n",
            "@callee = internal alias void (), ptr getelementptr (i8, ptr @data, i64 1)\n",
            "",
        ] {
            let fixture = format!(
                "{aliases}define void @DriverEntry() {{\n  call void @callee()\n  ret void\n}}\n",
            );
            require(
                IrModule::parse(&fixture).is_err(),
                "unresolved callable symbol was accepted",
            )?;
        }
        let report = analyze_root_fixture(
            r#"@data_alias = internal alias i8, ptr @data
@data = internal constant i8 0
@message = private constant [7 x i8] c" alias "
define void @DriverEntry() {
  ret void
}
"#,
        )?;
        require(
            report.violations.is_empty(),
            "noncallable data was rejected",
        )
    }

    /// Function addresses stored by a root become callback edges.
    #[test]
    fn address_store_roots_callback() -> Result<(), super::GateError> {
        let report = analyze_root_fixture(
            "; root\ndefine void @DriverEntry(ptr %slot) {\n  store ptr @callback, ptr %slot\n  ret void\n}\n\
             ; callback\ndefine internal void @callback() {\n  call void @panic_sink()\n  ret void\n}\n\
             ; core::panicking::panic_fmt\ndefine internal void @panic_sink() {\n  ret void\n}\n",
        )?;
        require(
            report.violations.len() == 1,
            "stored callback did not produce one violation",
        )
    }

    /// Unknown indirect calls with no typed candidate fail closed.
    #[test]
    fn unresolved_indirect_call_fails_closed() -> Result<(), super::GateError> {
        let report = analyze_root_fixture(
            "; root\ndefine void @DriverEntry(ptr %callback) {\n  call i32 %callback(i64 1)\n  ret void\n}\n",
        )?;
        let Some(violation) = report.violations.first() else {
            return Err(super::GateError::InvalidIr(
                "expected an unresolved indirect violation".to_owned(),
            ));
        };
        require(
            violation.category == "unresolved indirect call",
            "indirect call did not fail closed",
        )
    }

    /// Indirect calls expand to every address-taken compatible function.
    #[test]
    fn indirect_call_reaches_typed_address_target() -> Result<(), super::GateError> {
        let report = analyze_root_fixture(
            "; root\ndefine void @DriverEntry(ptr %slot, ptr %callback) {\n  store ptr @typed, ptr %slot\n  call void %callback(ptr null)\n  ret void\n}\n\
             ; typed\ndefine internal void @typed(ptr %value) {\n  call void @panic_sink()\n  ret void\n}\n\
             ; core::panicking::panic_fmt\ndefine internal void @panic_sink() {\n  ret void\n}\n",
        )?;
        require(
            report
                .violations
                .iter()
                .any(|violation| violation.category == Sink::Panic.category()),
            "typed indirect target was not reached",
        )
    }

    /// Callback-only roots fail closed when their indirect callee has no typed target.
    #[test]
    fn callback_audit_rejects_unresolved_indirect_call() -> Result<(), super::GateError> {
        let module = IrModule::parse(&release_contract_fixture(
            successful_lower_submission(),
            "call void %callback(ptr null)\n  ret i32 -1073741802",
            "",
        ))?;
        let mut violations = Vec::new();
        module.audit_nonallocating_callbacks(&mut violations)?;
        require(
            violations
                .iter()
                .any(|violation| violation.category == "unresolved indirect call"),
            "callback audit accepted an unresolved indirect call",
        )
    }

    /// A publication root fails closed when its indirect callee is unresolved.
    #[test]
    fn publication_audit_rejects_unresolved_indirect_call() -> Result<(), super::GateError> {
        let module = IrModule::parse(&release_contract_fixture(
            successful_lower_submission(),
            "ret i32 -1073741802",
            "call void %callback(ptr null)",
        ))?;
        let mut violations = Vec::new();
        module.audit_publications(&mut violations)?;
        require(
            violations
                .iter()
                .any(|violation| violation.category == "unresolved indirect call"),
            "publication audit accepted an unresolved indirect call",
        )
    }

    /// Only the enumerated fatal function may invoke the bugcheck import.
    #[test]
    fn bugcheck_requires_enumerated_caller() -> Result<(), super::GateError> {
        let allowed = analyze_root_fixture(
            "; root\ndefine void @DriverEntry() {\n  call void @fatal()\n  ret void\n}\n\
             ; <ext4win::kernel::fatal::KernelWideInconsistency>::bugcheck\n\
             define internal void @fatal() {\n  call void @KeBugCheckEx()\n  ret void\n}\n\
             declare void @KeBugCheckEx()\n",
        )?;
        require(
            allowed.violations.is_empty(),
            "enumerated fatal caller was rejected",
        )?;

        let rejected = analyze_root_fixture(
            "; root\ndefine void @DriverEntry() {\n  call void @wrong()\n  ret void\n}\n\
             ; wrong\ndefine internal void @wrong() {\n  call void @KeBugCheckEx()\n  ret void\n}\n\
             declare void @KeBugCheckEx()\n",
        )?;
        require(
            rejected.violations.len() == 1,
            "non-fatal bugcheck caller was accepted",
        )
    }

    /// Sink classification includes the explicit non-panic terminal classes.
    #[test]
    fn terminal_sink_classes_are_explicit() -> Result<(), super::GateError> {
        require(
            classify_sink("oom", "alloc::alloc::handle_alloc_error") == Some(Sink::OutOfMemory),
            "OOM sink class is absent",
        )?;
        require(
            classify_sink("copy", "core::slice::<impl [T]>::copy_from_slice") == Some(Sink::Copy),
            "copy sink class is absent",
        )?;
        require(
            classify_sink("sort", "core::slice::sort::stable::sort") == Some(Sink::Sort),
            "sort sink class is absent",
        )
    }

    /// Only the first forbidden node on a selected path is reported.
    #[test]
    fn nested_sinks_report_frontier_only() -> Result<(), super::GateError> {
        let report = analyze_root_fixture(
            "; root\ndefine void @DriverEntry() {\n  call void @sort_entry()\n  ret void\n}\n\
             ; core::slice::sort::stable::driftsort_main\n\
             define internal void @sort_entry() {\n  call void @panic_sink()\n  ret void\n}\n\
             ; core::panicking::panic_fmt\ndefine internal void @panic_sink() {\n  ret void\n}\n",
        )?;
        require(
            report.violations.len() == 1
                && report
                    .violations
                    .first()
                    .is_some_and(|violation| violation.category == Sink::Sort.category()),
            "nested sinks were not collapsed to the frontier",
        )
    }

    /// The release lower protocol accepts one paired registration/submission and only the private
    /// completion stop status.
    #[test]
    fn lower_release_protocol_is_artifact_checked() -> Result<(), super::GateError> {
        let valid =
            release_contract_fixture(successful_lower_submission(), "ret i32 -1073741802", "");
        require(
            IrModule::parse(&valid)?
                .analyze_release()?
                .violations
                .is_empty(),
            "valid lower release protocol was rejected",
        )?;

        let missing_submit =
            release_contract_fixture(missing_lower_submission(), "ret i32 -1073741802", "");
        let missing_submit = IrModule::parse(&missing_submit)?.analyze_release()?;
        require(
            missing_submit
                .violations
                .iter()
                .any(|violation| violation.category == "lower submission protocol"),
            "registration without lower submission was accepted",
        )?;

        let bypassable_submit =
            release_contract_fixture(bypassable_lower_submission(), "ret i32 -1073741802", "");
        let bypassable_submit = IrModule::parse(&bypassable_submit)?.analyze_release()?;
        require(
            bypassable_submit
                .violations
                .iter()
                .any(|violation| violation.category == "lower submission protocol"),
            "a registration-success path that bypasses lower submission was accepted",
        )?;

        let wrong_completion =
            release_contract_fixture(successful_lower_submission(), "ret i32 0", "");
        let wrong_completion = IrModule::parse(&wrong_completion)?.analyze_release()?;
        require(
            wrong_completion
                .violations
                .iter()
                .any(|violation| violation.category == "lower completion protocol"),
            "completion status other than MORE_PROCESSING_REQUIRED was accepted",
        )?;

        let allocating_completion = release_contract_fixture(
            successful_lower_submission(),
            "%allocation = call ptr @ExAllocatePool2(i64 64, i64 32, i32 1)\n  ret i32 -1073741802",
            "",
        );
        let allocating_completion = IrModule::parse(&allocating_completion)?.analyze_release()?;
        require(
            allocating_completion
                .violations
                .iter()
                .any(|violation| violation.category == "callback allocation/blocking"),
            "allocating completion callback was accepted",
        )?;

        let private_irp_allocating_completion = release_contract_fixture(
            successful_lower_submission(),
            "%allocation = call ptr @IoAllocateIrp(i8 1, i8 0)\n  ret i32 -1073741802",
            "",
        );
        let private_irp_allocating_completion =
            IrModule::parse(&private_irp_allocating_completion)?.analyze_release()?;
        require(
            private_irp_allocating_completion
                .violations
                .iter()
                .any(|violation| violation.category == "callback allocation/blocking"),
            "private IRP allocation from a completion callback was accepted",
        )
    }

    /// Success may branch through accounting work, but cannot bypass or indefinitely defer submission.
    #[test]
    fn lower_submission_audits_all_success_paths() -> Result<(), GateError> {
        for (flow, accepted) in [
            (
                "  br i1 true, label %account, label %submit\n\
                 account:\n  call void @account_io()\n  br label %submit\n\
                 submit:\n",
                true,
            ),
            (
                "  switch i32 0, label %invalid [\n\
                   i32 0, label %account\n\
                   i32 1, label %submit\n  ]\n\
                 invalid:\n  unreachable\n\
                 account:\n  call void @account_io()\n  br label %submit\n\
                 submit:\n",
                true,
            ),
            (
                "  br i1 true, label %wait, label %submit\n\
                 wait:\n  br label %wait\n\
                 submit:\n",
                false,
            ),
            ("  br label %missing\nsubmit:\n", false),
            (
                "  %result = invoke i32 @invoke_account() to label %submit unwind label %exit\n\
                 exit:\n  ret void\n\
                 submit:\n",
                false,
            ),
        ] {
            let body = successful_lower_submission().replace(
                "registration_succeeded:\n",
                &format!("registration_succeeded:\n{flow}"),
            );
            let mut fixture = release_contract_fixture(&body, "ret i32 -1073741802", "");
            fixture.push_str("declare void @account_io()\ndeclare i32 @invoke_account()\n");
            let report = IrModule::parse(&fixture)?.analyze_release()?;
            require(
                report
                    .violations
                    .iter()
                    .all(|violation| violation.category != "lower submission protocol")
                    == accepted,
                "registration-success control flow produced the wrong handoff verdict",
            )?;
        }
        Ok(())
    }

    /// Callback auditing must conservatively follow every resolved indirect target.
    #[test]
    fn callback_audit_follows_resolved_indirect_targets() -> Result<(), super::GateError> {
        let mut fixture = release_contract_fixture(
            successful_lower_submission(),
            "call void %context()\n  ret i32 -1073741802",
            "",
        );
        fixture.push_str(
            "@destination = internal global ptr @allocating_destination\n\
             ; fixture::allocating_destination\n\
             define internal void @allocating_destination() {\n\
               %allocation = call ptr @ExAllocatePool2(i64 64, i64 32, i32 1)\n\
               ret void\n\
             }\n",
        );
        let report = IrModule::parse(&fixture)?.analyze_release()?;
        require(
            report
                .violations
                .iter()
                .any(|violation| violation.category == "callback allocation/blocking"),
            "allocation through a resolved indirect callback target was accepted",
        )
    }

    /// IRP cancellation and timer callbacks must remain nonblocking and allocation-free.
    #[test]
    fn cancellation_and_timers_are_artifact_checked() -> Result<(), GateError> {
        let fixture =
            release_contract_fixture(successful_lower_submission(), "ret i32 -1073741802", "");
        let map = link_map_fixture(1, 0x0001_8000_0000, 0x0001_8000_1000, 0x0001_8000_2000);
        require(
            IrModule::parse(&fixture)?
                .analyze_release()?
                .violations
                .is_empty(),
            "valid reactor callbacks were rejected",
        )?;
        LinkMap::parse(&map)?;
        let timer_args = "ptr %dpc, ptr %context, ptr %arg1, ptr %arg2";
        for (display, linked, symbol, arguments) in [
            (
                IRP_CANCEL_CALLBACK,
                "irp_cancelled",
                "cancel",
                "ptr %device, ptr %irp",
            ),
            (
                "ext4win::irp::reactor::timers::operation_timer_dpc",
                "operation_timer_dpc",
                "operation_timer",
                timer_args,
            ),
            (
                "ext4win::irp::reactor::timers::actor_timer_dpc",
                "actor_timer_dpc",
                "actor_timer",
                timer_args,
            ),
        ] {
            let missing = fixture.replace(display, "fixture::unrelated_callback");
            let report = IrModule::parse(&missing)?.analyze_release()?;
            require(
                report.violations.iter().any(|violation| {
                    violation.category == "callback protocol"
                        && violation.path.iter().any(|step| step.contains(display))
                }),
                "missing reactor callback was accepted in IR",
            )?;
            require(
                LinkMap::parse(&map.replace(linked, "")).is_err(),
                "missing reactor callback was accepted in the link map",
            )?;
            for (call, declaration) in [
                (
                    "%allocation = call ptr @ExAllocatePool2(i64 64, i64 32, i32 1)",
                    "",
                ),
                (
                    "call void @KeWaitForSingleObject()",
                    "declare void @KeWaitForSingleObject()\n",
                ),
            ] {
                let callback =
                    format!("define internal void @{symbol}({arguments}) {{\n  ret void\n}}");
                let mut forbidden = fixture.replace(
                    &callback,
                    &callback.replace("  ret void", "  call void @callback_work()\n  ret void"),
                );
                forbidden.push_str(&format!(
                    "; fixture::callback_work\n\
                     define internal void @callback_work() {{\n  {call}\n  ret void\n}}\n\
                     {declaration}"
                ));
                let report = IrModule::parse(&forbidden)?.analyze_release()?;
                require(
                    report.violations.iter().any(|violation| {
                        violation.category == "callback allocation/blocking"
                            && violation.path.first().is_some_and(|root| root == display)
                    }),
                    "reactor callback reached forbidden work without rejection",
                )?;
            }
        }
        Ok(())
    }

    /// Release audits must not disappear when an unrelated allocator import is absent.
    #[test]
    fn release_contracts_do_not_depend_on_allocator_imports() -> Result<(), super::GateError> {
        let fixture =
            release_contract_fixture(missing_lower_submission(), "ret i32 -1073741802", "")
                .replace("declare ptr @ExAllocatePool2(i64, i64, i32)\n", "");
        let report = IrModule::parse(&fixture)?.analyze_release()?;
        require(
            report
                .violations
                .iter()
                .any(|violation| violation.category == "lower submission protocol"),
            "allocator import removal disabled lower protocol auditing",
        )
    }

    /// A missing publication root would make the allocation audit vacuous.
    #[test]
    fn release_contract_requires_every_publication() -> Result<(), super::GateError> {
        let fixture =
            release_contract_fixture(successful_lower_submission(), "ret i32 -1073741802", "");
        for root in PUBLICATION_ROOTS {
            let missing = fixture.replace(root, "fixture::missing_publish");
            let missing = IrModule::parse(&missing)?.analyze_release()?;
            require(
                missing
                    .violations
                    .iter()
                    .any(|violation| violation.category == "publication allocation"),
                "missing publication root was accepted",
            )?;
        }
        Ok(())
    }

    /// A publication may move and release prepared values but cannot allocate or construct
    /// mutable CNG state.
    #[test]
    fn publication_rejects_allocator_reachability() -> Result<(), super::GateError> {
        let fixture = release_contract_fixture(
            successful_lower_submission(),
            "ret i32 -1073741802",
            "  %allocation = call ptr @ExAllocatePool2(i64 64, i64 32, i32 1)",
        );
        let report = IrModule::parse(&fixture)?.analyze_release()?;
        require(
            report
                .violations
                .iter()
                .any(|violation| violation.category == "publication allocation"),
            "publication allocator path was accepted",
        )
    }
}
