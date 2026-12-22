//! OLE2 and OOXML: VBA extraction (MS-OVBA streams, nested packages, remote templates, XLM) and the
//! cleaner that rewrites the file without its macros.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = genra_av_core::extract::facts(data);
    let _ = genra_av_core::clean::clean(data);
});
