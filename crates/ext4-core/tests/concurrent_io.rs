//! Concurrent read and mutation contracts over independently generated ext4 journal fixtures.

#![feature(allocator_ext)]
#![expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]

extern crate alloc;

use alloc::{boxed::Box, vec::Vec};
use ext4_core::*;
use sha2::Digest as _;

#[path = "concurrent_io/allocation.rs"]
mod allocation;
#[path = "concurrent_io/casefold.rs"]
mod casefold;
#[path = "concurrent_io/contiguous.rs"]
mod contiguous;
#[path = "concurrent_io/durability.rs"]
mod durability;
#[path = "concurrent_io/encryption.rs"]
mod encryption;
#[path = "concurrent_io/epochs.rs"]
mod epochs;
#[path = "concurrent_io/fast_commit.rs"]
mod fast_commit;
#[path = "concurrent_io/fixture.rs"]
mod fixture;
#[path = "concurrent_io/format_validation.rs"]
mod format_validation;
#[path = "concurrent_io/group_commit.rs"]
mod group_commit;
#[path = "concurrent_io/inline_data.rs"]
mod inline_data;
#[path = "concurrent_io/journal.rs"]
mod journal;
#[path = "concurrent_io/mmp.rs"]
mod mmp;
#[path = "concurrent_io/namespace.rs"]
mod namespace;
#[path = "concurrent_io/read_ahead.rs"]
mod read_ahead;
#[path = "concurrent_io/recovery.rs"]
mod recovery;
#[path = "concurrent_io/relocation.rs"]
mod relocation;
#[path = "concurrent_io/session.rs"]
mod session;
#[path = "concurrent_io/trim.rs"]
mod trim;
#[path = "concurrent_io/verity.rs"]
mod verity;
#[path = "concurrent_io/xattr.rs"]
mod xattr;

use fixture::{
    ContextCrypto, Disk, Fixture, MountBoundary, PlainCrypto, casefold_fixture, fixture_crc32c,
    fixture_inode_offset, fixture_u32, fixture_with_incompatible_features, inline_fixture,
    namespace_owner,
};
