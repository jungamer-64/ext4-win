use super::*;
use crate::process::{
    combine_verification_and_cleanup, create_task_directory, remove_task_directory, require_file,
    run_checked, run_checked_output, sha256_file,
};
use alloc::collections::BTreeSet;
use core::{error::Error, fmt::Write as _, mem::size_of};
use std::{ffi::OsStr, path::PathBuf, process::Stdio};

/// Independent orphan-file/chain encoders and recovery oracles.
mod orphan;

/// Independent inode-field and data-journaling interoperability vectors.
mod inode;

/// Kernel RO mount observations compared with current-source core execution.
mod readonly;
pub(crate) use readonly::verify_ro_interop;

mod crash;
mod debugfs;
mod fast_commit;
mod htree;
mod image;
mod journal_fixtures;
mod journal_image;
mod journal_replay;
mod live_recovery;
mod mutation;
mod quota;
mod retained;

pub(crate) use htree::verify_htree_interop;
pub(crate) use journal_fixtures::verify_journal_fixture_provenance;
use journal_fixtures::{journal_fixture_directory, parse_journal_fixture_manifest};
use journal_image::JournalInteropCase;
use journal_replay::{verify_external_journal_fixture, verify_linux_generated_journal_case};
use live_recovery::verify_live_recovery_fixture;
#[cfg(windows)]
pub(crate) use live_recovery::{
    LIVE_RECOVERY_PATH, LIVE_RECOVERY_PAYLOAD, stage_live_journal_recovery,
};
use mutation::verify_internal_mutation_profiles;
pub(crate) use retained::verify_retained_internal_interop;

/// Generates JBD2 records with e2fsprogs, replays them through the production core state machine,
/// clean-closes the image, and asks e2fsck to independently validate the result.
///
/// # Errors
///
/// Returns an error when Linux or the manifest-pinned e2fsprogs release is unavailable, fixture
/// generation fails, the core mount or close protocol rejects an image, replay differs from the
/// expected latest committed payload, e2fsck reports damage, or temporary artifact cleanup fails.
pub(crate) fn verify_journal_interop(repository_root: &Path) -> TaskResult<()> {
    let fixture_directory = journal_fixture_directory(repository_root);
    let manifest = parse_journal_fixture_manifest(&fixture_directory.join("provenance.manifest"))?;
    let linux = LinuxEnvironment::require(&manifest.e2fsprogs_version)?;
    let temporary_root = create_task_directory(repository_root, "journal-interop")?;
    let cases = [
        JournalInteropCase {
            block_size: 1024,
            checksum_version: 2,
            block_numbers_64bit: false,
            revokes: true,
        },
        JournalInteropCase {
            block_size: 1024,
            checksum_version: 3,
            block_numbers_64bit: true,
            revokes: true,
        },
        JournalInteropCase {
            block_size: 2048,
            checksum_version: 2,
            block_numbers_64bit: true,
            revokes: true,
        },
        JournalInteropCase {
            block_size: 2048,
            checksum_version: 3,
            block_numbers_64bit: false,
            revokes: true,
        },
        JournalInteropCase {
            block_size: 4096,
            checksum_version: 2,
            block_numbers_64bit: false,
            revokes: true,
        },
        JournalInteropCase {
            block_size: 4096,
            checksum_version: 3,
            block_numbers_64bit: true,
            revokes: true,
        },
    ];
    let verification = (|| -> TaskResult<()> {
        fast_commit::verify_recovery(linux, &temporary_root)?;
        quota::verify_quota_mutation(linux, &temporary_root)?;
        inode::verify_inode_contracts(linux, &temporary_root)?;
        orphan::verify_orphan_recovery(linux, &temporary_root)?;
        verify_internal_mutation_profiles(linux, &temporary_root)?;
        verify_live_recovery_fixture(linux, &temporary_root)?;
        for case in cases {
            verify_linux_generated_journal_case(linux, &temporary_root, case)?;
        }
        for fixture in &manifest.fixtures {
            verify_external_journal_fixture(linux, &fixture_directory, &temporary_root, fixture)?;
        }
        Ok(())
    })();
    if verification.is_err() {
        eprintln!(
            "journal interoperability work retained: {}",
            temporary_root.display()
        );
    }
    verification?;
    remove_task_directory(repository_root, &temporary_root, "journal-interop")?;
    println!("JBD2 Linux -> core recovery and clean-close interoperability: PASS");
    Ok(())
}
