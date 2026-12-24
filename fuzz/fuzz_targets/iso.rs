//! Disk images: the ISO 9660 / Joliet directory walk and every entry's range.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for e in genra_av_core::iso::list(data).0 {
        let _ = &data[e.offset..e.offset + e.size];
    }
});
