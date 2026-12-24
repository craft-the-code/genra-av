//! Windows installer packages: the string pool, the tables that say what runs, the files carried.
#![no_main]
use genra_av_core::msi;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = msi::shape(data);
    if let Some(mut m) = msi::open(data) {
        let _ = msi::table_findings(&mut m);
    }
});
