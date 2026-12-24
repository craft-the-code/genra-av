//! Replays the fuzz seeds and every kept crash (fuzz/seeds, fuzz/regressions) through the same entry
//! points as the fuzz targets, on the stable toolchain, in the ordinary `cargo test`. A crash the
//! fuzzer found goes into fuzz/regressions/<target>/ with its fix, and stays fixed.

use std::path::{Path, PathBuf};

const NAMES: &[&str] = &["a.docm", "a.xls", "a.zip", "a.js", "a.vbs", "a.ps1", "a.hta", "a.lnk", "a.url", "a.exe", "a.pdf", "a.bin", "a.iso", "a.7z", "a.cab", "a.tar", "a.tar.gz"];

fn run(target: &str, data: &[u8]) {
    match target {
        "scan" => {
            let Some((&pick, rest)) = data.split_first() else { return };
            let name = NAMES[pick as usize % NAMES.len()];
            // A panic inside is caught and reported as a finding: here it is a failure.
            let r = genra_av_core::scan_named(name, rest, None, None);
            assert!(r.findings.iter().all(|f| f.rule != "builtin.scan_failed"));
            let _ = genra_av_core::facts::facts(name, rest);
        }
        "office" => {
            let _ = genra_av_core::extract::facts(data);
            let _ = genra_av_core::clean::clean(data);
        }
        "pe" => {
            let _ = genra_av_core::pe::parse(data);
            let _ = genra_av_core::programs::findings("Hoa don.exe", data);
        }
        "ovba" => {
            if let Ok(dir) = genra_av_core::ovba::decompress(data) {
                let _ = genra_av_core::ovba::modules(&dir);
            }
            let _ = genra_av_core::ovba::modules(data);
        }
        "lnk" => {
            let _ = genra_av_core::heur::parse_lnk(data);
            let _ = genra_av_core::heur::lnk_findings(data);
        }
        "iso" => {
            for e in genra_av_core::iso::list(data).0 {
                let _ = &data[e.offset..e.offset + e.size];
            }
        }
        "pdf" => {
            let _ = genra_av_core::pdf::findings(data);
        }
        "rar" => {
            for (at, n) in genra_av_core::rar::list(data).entries.into_iter().filter_map(|e| e.stored) {
                let _ = &data[at..at + n];
            }
        }
        "sevenz" => genra_av_core::sevenz::read(data, &genra_av_core::sevenz::list(data, 1000), 1 << 20, 1 << 22, |_, _| true),
        "cabinet" => genra_av_core::cabinet::read(data, &genra_av_core::cabinet::list(data), 1 << 20, 1 << 22, |_, _| true),
        "msi" => {
            let _ = genra_av_core::msi::shape(data);
            if let Some(mut m) = genra_av_core::msi::open(data) {
                let _ = genra_av_core::msi::table_findings(&mut m);
            }
        }
        "tar" => {
            for e in genra_av_core::tar::list(data).0 {
                let _ = &data[e.offset..e.offset + e.size];
            }
            let _ = genra_av_core::tar::gunzip(data, 1 << 20);
        }
        "rtf" => {
            let _ = genra_av_core::rtf::findings(data);
            let _ = genra_av_core::rtf::ole_findings(data);
        }
        other => panic!("fuzz input for an unknown target: {other}"),
    }
}

fn files(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let Ok(targets) = std::fs::read_dir(dir) else { return out };
    for t in targets.flatten() {
        let name = t.file_name().to_string_lossy().into_owned();
        for f in std::fs::read_dir(t.path()).into_iter().flatten().flatten() {
            if f.path().is_file() && !f.file_name().to_string_lossy().starts_with('.') {
                out.push((name.clone(), f.path()));
            }
        }
    }
    out
}

#[test]
fn fuzz_seeds_and_regressions_do_not_panic() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz");
    let mut all = files(&root.join("seeds"));
    all.extend(files(&root.join("regressions")));
    assert!(all.len() >= 10, "fuzz seeds missing: run write_fuzz_seeds (crates/core/src/fuzz_seeds.rs)");
    for (target, path) in all {
        let data = std::fs::read(&path).unwrap();
        // Also every prefix of small inputs: truncation is the cheapest malformation there is.
        run(&target, &data);
        if data.len() <= 4096 {
            for cut in (0..data.len()).step_by(7) {
                run(&target, &data[..cut]);
            }
        }
    }
}
