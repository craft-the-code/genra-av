//! RAR 4 and 5 block headers and every stored entry's range.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for (at, n) in genra_av_core::rar::list(data).entries.into_iter().filter_map(|e| e.stored) {
        let _ = &data[at..at + n];
    }
});
