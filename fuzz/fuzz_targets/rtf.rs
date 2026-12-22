//! RTF objects (hex data between control words) and the objects of OLE2 files.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = genra_av_core::rtf::findings(data);
    let _ = genra_av_core::rtf::ole_findings(data);
});
