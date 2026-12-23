#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    ext4_win_fuzz::assert_journal_recovery(data);
});
