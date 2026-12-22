//! PDF action counting, escaped names and Flate object streams.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = genra_av_core::pdf::findings(data);
});
