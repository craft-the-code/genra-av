//! The whole engine on one file, as the app reads it: every reader the file's bytes and name pick
//! (Office, zip, scripts, shortcuts, programs). The first byte chooses the name, so the checks that
//! read the extension are reached too.
#![no_main]
use libfuzzer_sys::fuzz_target;

const NAMES: &[&str] = &["a.docm", "a.xls", "a.zip", "a.js", "a.vbs", "a.ps1", "a.hta", "a.lnk", "a.url", "a.exe", "a.pdf", "a.bin", "a.iso", "a.7z", "a.cab", "a.tar", "a.tar.gz"];

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else { return };
    let name = NAMES[pick as usize % NAMES.len()];
    let _ = genra_av_core::scan_named(name, rest, None, None);
    let _ = genra_av_core::facts::facts(name, rest);
});
