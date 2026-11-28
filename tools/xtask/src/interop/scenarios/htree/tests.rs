use super::*;

/// # Errors
/// Returns a rejected complete oracle observation.
/// # Panics
/// Fails if a command failure can establish namespace absence or an atomic predecessor.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "independent oracle transcripts distinguish completed observations from failures"
)]
fn namespace_oracles_require_complete_observations() -> TaskResult<()> {
    let banner = "debugfs 1.47.2 (1-Jan-2025)\n";
    let listing = format!(
        "{banner}/2/040755/0/0/.//\n/2/040755/0/0/..//\n/11/040700/0/0/lost+found//\n/0/000000/0/0//0/\n\n"
    );
    verify_htree_fault_endpoint(&listing, "", MutationCommit::Pending, "old")?;
    assert!(verify_htree_fault_endpoint(&listing, "", MutationCommit::Durable, "lost").is_err());
    let mut new_listing = listing.clone();
    for (index, name) in htree_fault_names()?.iter().enumerate() {
        writeln!(
            &mut new_listing,
            "/{}/100644/0/0/{}/0/",
            index
                .checked_add(12)
                .ok_or_else(|| io::Error::other("inode overflow"))?,
            core::str::from_utf8(name.bytes())?
        )?;
    }
    verify_htree_fault_endpoint(
        &new_listing,
        "Root node dump",
        MutationCommit::Durable,
        "new",
    )?;
    for invalid in [
        String::new(),
        banner.to_owned(),
        format!("{banner}ls: Input/output error\n"),
        format!("{listing}ls: Inode checksum does not match inode\n"),
        format!("{listing}/2/040755/0/0/.//\n"),
        format!("{banner}/2/040755/0/0/.//\n"),
        format!("{listing}/12/100644/0/0/truncated"),
    ] {
        assert!(
            verify_htree_fault_endpoint(&invalid, "", MutationCommit::Pending, "invalid").is_err()
        );
    }
    Ok(())
}
