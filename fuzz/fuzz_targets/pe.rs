//! The Windows program reader: headers, sections, imports, resources, overlay.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = genra_av_core::pe::parse(data);
    let _ = genra_av_core::programs::findings("Hoa don.exe", data);
});
