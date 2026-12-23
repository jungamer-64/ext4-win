//! Native Windows host boundaries shared by diagnostics and the live driver harness.
//!
//! Handles own their native release operation. Fallible protocol completion is explicit;
//! dropping an owner is a fallback and never establishes a successful live validation.

#![deny(unsafe_code)]
#![cfg_attr(windows, feature(allocator_ext))]

extern crate alloc;

#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "this module exclusively owns validated Windows ABI calls and native handle lifetimes"
)]
mod native;
#[cfg(windows)]
pub use native::*;

mod case_sensitivity;
pub use case_sensitivity::DirectoryCaseSensitivity;

/// Select which inode a metadata operation addresses at the final path component.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum LinkMode {
    /// Inspect the link's own metadata.
    Itself,
    /// Resolve the target before querying the retained handle.
    Follow,
}

/// Linux identity and permissions with the Windows-visible stream size and link count.
/// Times are whole Unix seconds at the Windows metadata projection boundary.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PosixStat {
    /// Inode number without the Windows allocation generation.
    pub inode: u32,
    /// File type, special bits and rwx bits.
    pub mode: u16,
    /// Numeric owner before SID projection.
    pub uid: u32,
    /// Numeric group before SID projection.
    pub gid: u32,
    /// Accessible links accounting for pending deletion.
    pub links: u32,
    /// Logical EOF in bytes.
    pub size: u64,
    /// Charged allocation in bytes.
    pub allocation: u64,
    /// Last access.
    pub accessed: i64,
    /// Last content modification.
    pub modified: i64,
    /// Last metadata change.
    pub changed: i64,
    /// Creation time, or the driver's change-time fallback.
    pub created: i64,
}
