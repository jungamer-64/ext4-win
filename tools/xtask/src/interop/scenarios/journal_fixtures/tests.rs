#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use super::*;

/// The provenance grammar accepts exactly the three promised profiles and rejects path escape.
#[test]
fn journal_manifest_parser_owns_profile_and_path_validation() {
    let manifest = fixture_manifest("external-1k-v2-32.filesystem.img");
    let parsed = parse_journal_fixture_manifest_text(&manifest);
    assert!(
        parsed.is_ok(),
        "valid fixture manifest must parse: {parsed:?}"
    );
    let Some(parsed) = parsed.ok() else {
        return;
    };
    assert_eq!(parsed.e2fsprogs_version, "9.8.7");
    assert_eq!(parsed.fake_time, 1_700_000_000);
    assert_eq!(parsed.fixtures.len(), 3);

    let escaped = fixture_manifest("../external-1k-v2-32.filesystem.img");
    assert!(parse_journal_fixture_manifest_text(&escaped).is_err());
}

/// Returns one complete strict manifest while allowing its first filesystem path to vary.
fn fixture_manifest(first_filesystem: &str) -> String {
    let digest = "0".repeat(64);
    format!(
        "e2fsprogs 9.8.7\n\
         fake-time 1700000000\n\
         fixture external-1k-v2-32 1024 2 32 10000 11111111-1111-4111-8111-111111111111 {first_filesystem} {digest} aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa external-1k-v2-32.journal.img {digest}\n\
         fixture external-2k-v3-64 2048 3 64 27 22222222-2222-4222-8222-222222222222 external-2k-v3-64.filesystem.img {digest} bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb external-2k-v3-64.journal.img {digest}\n\
         fixture external-4k-v3-64 4096 3 64 9 33333333-3333-4333-8333-333333333333 external-4k-v3-64.filesystem.img {digest} cccccccc-cccc-4ccc-8ccc-cccccccccccc external-4k-v3-64.journal.img {digest}\n"
    )
}
