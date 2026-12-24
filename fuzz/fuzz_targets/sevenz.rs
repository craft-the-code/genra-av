//! 7z headers and every block's decoder, under the memory limit the scanner uses.
#![no_main]
use genra_av_core::sevenz;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| sevenz::read(data, &sevenz::list(data, 1000), 1 << 20, 1 << 22, |_, _| true));
