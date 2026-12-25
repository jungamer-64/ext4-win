//! Disposable VHDX validation with storage cleanup preceding driver retirement.
#[cfg(windows)]
mod owner;
#[cfg(not(windows))]
use crate::TaskResult;
#[cfg(windows)]
pub(crate) use owner::{
    READ_REMOUNT_PAYLOAD, check_live_driver_host, cleanup_live_vhdx_session, prepare_live_vhdx,
    read_remount_payload, verify_live_vhdx,
};
#[cfg(windows)]
pub(crate) use owner::{benchmark_build, benchmark_mount, benchmark_multi_file};
#[cfg(not(windows))]
use std::{ffi::OsStr, io, path::Path};
/// Who establishes Driver Verifier coverage for each image load.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum VerifierPlan {
    /// Measurements require that no driver is verified in the current boot.
    #[cfg(windows)]
    Inactive,
    /// The session enables the runtime rule classes on each loaded image.
    Runtime,
    /// The dedicated guest boots with all I/O rules and Deadlock Detection enabled.
    ConfiguredAtBoot,
}

/// Rejects Windows live validation on portable hosts.
/// # Errors
/// Always returns Unsupported outside Windows.
#[cfg(not(windows))]
pub(crate) fn check_live_driver_host(_root: &Path) -> TaskResult<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "live VHDX validation requires a dedicated elevated Windows host",
    )
    .into())
}
/// Rejects Windows storage mutation on portable hosts.
/// # Errors
/// Always returns Unsupported outside Windows.
#[cfg(not(windows))]
pub(crate) fn verify_live_vhdx(
    root: &Path,
    _id: &OsStr,
    _verifier: VerifierPlan,
) -> TaskResult<()> {
    check_live_driver_host(root)
}
/// Rejects preparation of disposable Windows storage on portable hosts.
/// # Errors
/// Always returns Unsupported outside Windows.
#[cfg(not(windows))]
pub(crate) fn prepare_live_vhdx(root: &Path, _id: &OsStr) -> TaskResult<()> {
    check_live_driver_host(root)
}
/// Rejects driver performance measurement on unsupported hosts.
/// # Errors
/// Always returns Unsupported outside Windows.
#[cfg(not(windows))]
pub(crate) fn benchmark_multi_file(root: &Path, _case: &OsStr) -> TaskResult<()> {
    check_live_driver_host(root)
}
/// # Errors
/// Requires native Windows build tools and a loaded ext4win image.
#[cfg(not(windows))]
pub(crate) fn benchmark_build(root: &Path, _project: &OsStr) -> TaskResult<()> {
    check_live_driver_host(root)
}
/// Rejects mount benchmarking outside a live Windows host.
/// # Errors
/// Returns Unsupported because the benchmark needs native mount IRPs and ETW.
#[cfg(not(windows))]
pub(crate) fn benchmark_mount(root: &Path, _fixtures: &Path) -> TaskResult<()> {
    check_live_driver_host(root)
}
/// Rejects Windows storage reconciliation on portable hosts.
/// # Errors
/// Always returns Unsupported outside Windows.
#[cfg(not(windows))]
pub(crate) fn cleanup_live_vhdx_session(root: &Path, _id: &OsStr) -> TaskResult<()> {
    check_live_driver_host(root)
}
