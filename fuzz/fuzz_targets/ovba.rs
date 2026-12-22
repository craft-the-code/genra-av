//! MS-OVBA decompression and the `dir` stream's module records.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(dir) = genra_av_core::ovba::decompress(data) {
        let _ = genra_av_core::ovba::modules(&dir);
    }
    let _ = genra_av_core::ovba::modules(data);
});
