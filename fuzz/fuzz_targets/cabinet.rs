//! Cabinet headers and the stored, MSZIP and LZX data blocks behind them.
#![no_main]
use genra_av_core::cabinet;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| cabinet::read(data, &cabinet::list(data), 1 << 20, 1 << 22, |_, _| true));
