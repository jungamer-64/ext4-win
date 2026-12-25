use crate::{
    TaskResult,
    development::{
        fuzz_campaign, verify_driver, verify_fuzz_replay, verify_portable, verify_windows_host,
    },
    driver_load::{
        UnloadRequest, check_hosted_driver_host, cleanup_driver_load_session,
        prepare_hosted_driver_load, resolve_driver_store_image, unload_requester,
        verify_hosted_driver_load,
    },
    interop::{
        verify_htree_interop, verify_journal_fixture_provenance, verify_journal_interop,
        verify_retained_internal_interop, verify_ro_interop,
    },
    live::{
        VerifierPlan, benchmark_build, benchmark_mount, benchmark_multi_file,
        check_live_driver_host, cleanup_live_vhdx_session, prepare_live_vhdx, verify_live_vhdx,
    },
    process::repository_root,
    production::verify_production_driver,
};
use std::{env, ffi::OsStr, io, process::ExitCode};

/// One supported host workflow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Task {
    /// Builds the driver from its signed source snapshot on its own mounted volume.
    BenchmarkBuild,
    /// Measures one part of the file I/O matrix on an identity-bound disposable live session.
    BenchmarkMultiFile,
    /// Measures mount phases against reusable disposable ext4 fixtures.
    BenchmarkMount,
    /// Runs the complete host-independent development gate.
    Portable,
    /// Exercises the real elevated Windows ETW provider and consumer ABI.
    WindowsHost,
    /// Checks, tests, lints, and documents the Windows driver crate.
    Driver,
    /// Replays every tracked corpus through its declared fuzz target once.
    FuzzReplay,
    /// Runs bounded mutation campaigns over independently seeded corpora.
    FuzzCampaign,
    /// Generates Linux JBD2 transactions and verifies core recovery in both directions.
    JournalInterop,
    /// Opt-in validation of a retained regular file on an internal JBD2 fixture.
    RetainedInternalInterop,
    /// Exercises bounded HTree reads and local updates against fresh ext4 images.
    HtreeInterop,
    /// Compares read-only recovery with native Linux kernel mounts.
    RoInterop,
    /// Reproduces tracked external-journal fixtures under the pinned Linux toolchain.
    JournalFixtureProvenance,
    /// Builds and verifies one signed, identity-bound Windows driver bundle.
    ProductionDriver,
    /// Performs read-only validation of a hosted kernel-load smoke host.
    CheckHostedDriverHost,
    /// Installs one verified bundle with the service stopped.
    PrepareHostedDriverLoad,
    /// Proves demand-start initialization for a prepared driver-load session.
    VerifyHostedDriverLoad,
    /// Reconciles one interrupted DriverStore/service lifecycle session.
    CleanupDriverLoadSession,
    /// Sends a secured lifecycle request from a separately supervised requester.
    UnloadDriver(UnloadRequest),
    /// Resolves an OEM package image in an isolated read-only SetupAPI requester.
    ResolveDriverStoreImage,
    /// Performs read-only validation of a dedicated live-driver host.
    CheckLiveDriverHost,
    /// Builds and installs a verified stopped driver with new disposable storage.
    PrepareLiveVhdx,
    /// Activates a prepared disposable session and requires workload and cleanup completion.
    VerifyLiveVhdx(VerifierPlan),
    /// Performs one fresh open in an isolated live-remount requester.
    #[cfg(windows)]
    ReadRemountPayload,
    /// Reconciles and removes one interrupted disposable VHDX session.
    CleanupLiveVhdxSession,
}

impl Task {
    /// Parses one exact task name.
    fn parse(argument: &OsStr) -> Option<Self> {
        #[cfg(windows)]
        if argument == crate::live::READ_REMOUNT_PAYLOAD {
            return Some(Self::ReadRemountPayload);
        }
        if argument == "benchmark-build" {
            Some(Self::BenchmarkBuild)
        } else if argument == "benchmark-multi-file" {
            Some(Self::BenchmarkMultiFile)
        } else if argument == "benchmark-mount" {
            Some(Self::BenchmarkMount)
        } else if argument == "verify-portable" {
            Some(Self::Portable)
        } else if argument == "verify-windows-host" {
            Some(Self::WindowsHost)
        } else if argument == "verify-driver" {
            Some(Self::Driver)
        } else if argument == "verify-fuzz-replay" {
            Some(Self::FuzzReplay)
        } else if argument == "fuzz" {
            Some(Self::FuzzCampaign)
        } else if argument == "verify-journal-interop" {
            Some(Self::JournalInterop)
        } else if argument == "verify-retained-internal-interop" {
            Some(Self::RetainedInternalInterop)
        } else if argument == "verify-ro-interop" {
            Some(Self::RoInterop)
        } else if argument == "verify-htree-interop" {
            Some(Self::HtreeInterop)
        } else if argument == "verify-journal-fixture-provenance" {
            Some(Self::JournalFixtureProvenance)
        } else if argument == "verify-production-driver" {
            Some(Self::ProductionDriver)
        } else if argument == "check-hosted-driver-host" {
            Some(Self::CheckHostedDriverHost)
        } else if argument == "prepare-hosted-driver-load" {
            Some(Self::PrepareHostedDriverLoad)
        } else if argument == "verify-hosted-driver-load" {
            Some(Self::VerifyHostedDriverLoad)
        } else if argument == "cleanup-driver-load-session" {
            Some(Self::CleanupDriverLoadSession)
        } else if argument == UnloadRequest::QuiesceMounts.command() {
            Some(Self::UnloadDriver(UnloadRequest::QuiesceMounts))
        } else if argument == UnloadRequest::PrepareUnload.command() {
            Some(Self::UnloadDriver(UnloadRequest::PrepareUnload))
        } else if argument == "resolve-driver-store-image" {
            Some(Self::ResolveDriverStoreImage)
        } else if argument == "check-live-driver-host" {
            Some(Self::CheckLiveDriverHost)
        } else if argument == "verify-live-vhdx" {
            Some(Self::VerifyLiveVhdx(VerifierPlan::Runtime))
        } else if argument == "verify-live-vhdx-boot-verifier" {
            Some(Self::VerifyLiveVhdx(VerifierPlan::ConfiguredAtBoot))
        } else if argument == "prepare-live-vhdx" {
            Some(Self::PrepareLiveVhdx)
        } else if argument == "cleanup-live-vhdx-session" {
            Some(Self::CleanupLiveVhdxSession)
        } else {
            None
        }
    }
}

/// Parses and runs one complete workflow from the process command line.
pub(crate) fn run() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask failed: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Parses and executes exactly one requested workflow.
///
/// # Errors
///
/// Returns an error for an invalid command line or any failed child workflow operation.
fn execute() -> TaskResult<()> {
    let mut arguments = env::args_os();
    let _binary = arguments.next();
    let task = arguments
        .next()
        .as_deref()
        .and_then(Task::parse)
        .ok_or_else(usage_error)?;
    let task_argument = arguments.next();
    if arguments.next().is_some() {
        return Err(usage_error().into());
    }

    let repository_root = repository_root()?;
    match task {
        Task::PrepareHostedDriverLoad => {
            let session_id = task_argument.as_deref().ok_or_else(usage_error)?;
            prepare_hosted_driver_load(&repository_root, session_id)
        }
        Task::VerifyHostedDriverLoad => {
            let session_id = task_argument.as_deref().ok_or_else(usage_error)?;
            verify_hosted_driver_load(&repository_root, session_id)
        }
        Task::CleanupDriverLoadSession => {
            let session_id = task_argument.as_deref().ok_or_else(usage_error)?;
            cleanup_driver_load_session(&repository_root, session_id)
        }
        Task::UnloadDriver(request) => {
            let session_id = task_argument.as_deref().ok_or_else(usage_error)?;
            unload_requester(&repository_root, session_id, request)
        }
        Task::ResolveDriverStoreImage => {
            let oem = task_argument.as_deref().ok_or_else(usage_error)?;
            resolve_driver_store_image(oem)
        }
        Task::CleanupLiveVhdxSession => {
            let session_id = task_argument.as_deref().ok_or_else(usage_error)?;
            cleanup_live_vhdx_session(&repository_root, session_id)
        }
        Task::BenchmarkBuild => {
            let session_id = task_argument.as_deref().ok_or_else(usage_error)?;
            benchmark_build(&repository_root, session_id)
        }
        Task::BenchmarkMultiFile => {
            let case = task_argument.as_deref().ok_or_else(usage_error)?;
            benchmark_multi_file(&repository_root, case)
        }
        Task::BenchmarkMount => {
            let path = task_argument.as_deref().ok_or_else(usage_error)?;
            benchmark_mount(&repository_root, std::path::Path::new(path))
        }
        Task::PrepareLiveVhdx => {
            let session_id = task_argument.as_deref().ok_or_else(usage_error)?;
            prepare_live_vhdx(&repository_root, session_id)
        }
        Task::VerifyLiveVhdx(verifier) => {
            let session_id = task_argument.as_deref().ok_or_else(usage_error)?;
            verify_live_vhdx(&repository_root, session_id, verifier)
        }
        #[cfg(windows)]
        Task::ReadRemountPayload => {
            let path = task_argument.as_deref().ok_or_else(usage_error)?;
            crate::live::read_remount_payload(std::path::Path::new(path))
        }

        Task::Portable
        | Task::WindowsHost
        | Task::Driver
        | Task::FuzzReplay
        | Task::FuzzCampaign
        | Task::JournalInterop
        | Task::RetainedInternalInterop
        | Task::HtreeInterop
        | Task::RoInterop
        | Task::JournalFixtureProvenance
        | Task::ProductionDriver
        | Task::CheckHostedDriverHost
        | Task::CheckLiveDriverHost => {
            if task_argument.is_some() {
                return Err(usage_error().into());
            }
            match task {
                Task::Portable => verify_portable(&repository_root),
                Task::WindowsHost => verify_windows_host(&repository_root),
                Task::Driver => verify_driver(&repository_root),
                Task::FuzzReplay => verify_fuzz_replay(&repository_root),
                Task::FuzzCampaign => fuzz_campaign(&repository_root),
                Task::JournalInterop => verify_journal_interop(&repository_root),
                Task::RetainedInternalInterop => verify_retained_internal_interop(&repository_root),
                Task::HtreeInterop => verify_htree_interop(&repository_root),
                Task::RoInterop => verify_ro_interop(&repository_root),
                Task::JournalFixtureProvenance => {
                    verify_journal_fixture_provenance(&repository_root)
                }
                Task::ProductionDriver => verify_production_driver(&repository_root),
                Task::CheckHostedDriverHost => check_hosted_driver_host(&repository_root),
                Task::CheckLiveDriverHost => check_live_driver_host(&repository_root),
                Task::PrepareHostedDriverLoad
                | Task::VerifyHostedDriverLoad
                | Task::CleanupDriverLoadSession
                | Task::CleanupLiveVhdxSession
                | Task::BenchmarkBuild
                | Task::BenchmarkMultiFile
                | Task::BenchmarkMount
                | Task::PrepareLiveVhdx
                | Task::VerifyLiveVhdx(_)
                | Task::UnloadDriver(_) => {
                    Err(io::Error::other("cleanup task lost its required argument").into())
                }
                Task::ResolveDriverStoreImage => {
                    Err(io::Error::other("package mapping lost its required OEM argument").into())
                }
                #[cfg(windows)]
                Task::ReadRemountPayload => Err(usage_error().into()),
            }
        }
    }
}

/// Returns the stable command-line contract.
fn usage_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: cargo xtask <verify-portable|verify-windows-host|verify-driver|verify-fuzz-replay|fuzz|verify-journal-interop|verify-retained-internal-interop|verify-ro-interop|verify-htree-interop|verify-journal-fixture-provenance|verify-production-driver|check-hosted-driver-host|prepare-hosted-driver-load SESSION_ID|verify-hosted-driver-load SESSION_ID|cleanup-driver-load-session SESSION_ID|quiesce-driver-mounts SESSION_ID|prepare-driver-unload SESSION_ID|resolve-driver-store-image OEM_INF|check-live-driver-host|prepare-live-vhdx SESSION_ID|verify-live-vhdx SESSION_ID|verify-live-vhdx-boot-verifier SESSION_ID|benchmark-build SESSION_ID|benchmark-multi-file CASE|benchmark-mount FIXTURE_DIR|cleanup-live-vhdx-session SESSION_ID>",
    )
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::{Task, *};

    /// Every documented workflow has one exact name and ambiguous names remain rejected.
    #[test]
    fn task_parser_accepts_only_documented_commands() {
        assert_eq!(
            Task::parse(OsStr::new("benchmark-build")),
            Some(Task::BenchmarkBuild)
        );
        assert_eq!(
            Task::parse(OsStr::new("benchmark-multi-file")),
            Some(Task::BenchmarkMultiFile)
        );
        assert_eq!(
            Task::parse(OsStr::new("verify-portable")),
            Some(Task::Portable)
        );
        assert_eq!(
            Task::parse(OsStr::new("verify-windows-host")),
            Some(Task::WindowsHost)
        );
        assert_eq!(Task::parse(OsStr::new("verify-driver")), Some(Task::Driver));
        assert_eq!(
            Task::parse(OsStr::new("verify-fuzz-replay")),
            Some(Task::FuzzReplay)
        );
        assert_eq!(Task::parse(OsStr::new("fuzz")), Some(Task::FuzzCampaign));
        assert_eq!(
            Task::parse(OsStr::new("verify-journal-interop")),
            Some(Task::JournalInterop)
        );
        assert_eq!(
            Task::parse(OsStr::new("verify-retained-internal-interop")),
            Some(Task::RetainedInternalInterop)
        );
        assert_eq!(
            Task::parse(OsStr::new("verify-htree-interop")),
            Some(Task::HtreeInterop)
        );
        assert_eq!(
            Task::parse(OsStr::new("verify-journal-fixture-provenance")),
            Some(Task::JournalFixtureProvenance)
        );
        assert_eq!(
            Task::parse(OsStr::new("verify-production-driver")),
            Some(Task::ProductionDriver)
        );
        assert_eq!(
            Task::parse(OsStr::new("check-hosted-driver-host")),
            Some(Task::CheckHostedDriverHost)
        );
        assert_eq!(
            Task::parse(OsStr::new("prepare-hosted-driver-load")),
            Some(Task::PrepareHostedDriverLoad)
        );
        assert_eq!(
            Task::parse(OsStr::new("verify-hosted-driver-load")),
            Some(Task::VerifyHostedDriverLoad)
        );
        assert_eq!(
            Task::parse(OsStr::new("cleanup-driver-load-session")),
            Some(Task::CleanupDriverLoadSession)
        );
        assert_eq!(
            Task::parse(OsStr::new("prepare-driver-unload")),
            Some(Task::UnloadDriver(UnloadRequest::PrepareUnload))
        );
        assert_eq!(
            Task::parse(OsStr::new("quiesce-driver-mounts")),
            Some(Task::UnloadDriver(UnloadRequest::QuiesceMounts))
        );
        assert_eq!(
            Task::parse(OsStr::new("resolve-driver-store-image")),
            Some(Task::ResolveDriverStoreImage)
        );
        assert_eq!(
            Task::parse(OsStr::new("check-live-driver-host")),
            Some(Task::CheckLiveDriverHost)
        );
        assert_eq!(
            Task::parse(OsStr::new("verify-live-vhdx")),
            Some(Task::VerifyLiveVhdx(VerifierPlan::Runtime))
        );
        assert_eq!(
            Task::parse(OsStr::new("verify-live-vhdx-boot-verifier")),
            Some(Task::VerifyLiveVhdx(VerifierPlan::ConfiguredAtBoot))
        );
        assert_eq!(
            Task::parse(OsStr::new("prepare-live-vhdx")),
            Some(Task::PrepareLiveVhdx)
        );
        assert_eq!(
            Task::parse(OsStr::new("cleanup-live-vhdx-session")),
            Some(Task::CleanupLiveVhdxSession)
        );
        assert_eq!(Task::parse(OsStr::new("verify")), None);
    }
}
