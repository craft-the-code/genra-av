//! tar entries and the range each one claims; gzip.
#![no_main]
use genra_av_core::tar;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for e in tar::list(data).0 {
        let _ = &data[e.offset..e.offset + e.size];
    }
    let _ = tar::gunzip(data, 1 << 20);
});
