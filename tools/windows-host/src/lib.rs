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

pub use ext4_control::stat::PosixStat;
