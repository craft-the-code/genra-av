//! Windows shortcuts (.lnk): header, link target and string data.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = genra_av_core::heur::parse_lnk(data);
    let _ = genra_av_core::heur::lnk_findings(data);
});
