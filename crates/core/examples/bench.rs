//! How fast a folder is scanned and how much memory that takes, for docs/testing/performance.md:
//!
//!   cargo run --release -p genra-av-core --example bench -- [--yara <rules.yar>] <folder>...
//!
//! Each number of threads is timed three times from an empty cache and the best is kept (the first
//! run also warms the disk cache), then once more with everything remembered.

use genra_av_core::reputation::Reputation;
use genra_av_core::scanner::{Cache, Context, DEEP, Walk, default_threads, walk_with};
use genra_av_core::yara::YaraRules;
use std::path::PathBuf;
use std::time::Instant;

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut reputation = Reputation::default();
    if args.first().is_some_and(|a| a == "--yara") {
        let source = std::fs::read_to_string(&args[1]).expect("the rule file");
        let t = Instant::now();
        reputation = reputation.with_yara(YaraRules::compile(&source).expect("rules that compile"), "bench");
        println!("YARA rules compiled in {:.2} s", t.elapsed().as_secs_f32());
        args.drain(..2);
    }
    let roots: Vec<PathBuf> = args.iter().map(PathBuf::from).collect();
    assert!(!roots.is_empty(), "give at least one folder");

    println!("| Threads | Files | MB | Seconds | MB/s | Again, all remembered |");
    println!("|---:|---:|---:|---:|---:|---:|");
    let mut counts = vec![1, 2, default_threads()];
    counts.sort_unstable();
    counts.dedup();
    for threads in counts {
        let opts = Walk { max_depth: DEEP, threads, ..Walk::quick() };
        let mut best = f32::MAX;
        let mut last = None;
        for _ in 0..3 {
            let mut ctx = Context::new(None, Some(&reputation), Cache::default());
            let t = Instant::now();
            let s = walk_with(&mut ctx, &roots, &opts, |_| {});
            best = best.min(t.elapsed().as_secs_f32());
            last = Some((s.files_read, ctx));
        }
        let (files, mut ctx) = last.expect("three runs");
        let mut bytes = 0u64;
        let t = Instant::now();
        walk_with(&mut ctx, &roots, &opts, |p| bytes += p.metadata().map_or(0, |m| m.len()));
        let again = t.elapsed().as_secs_f32();
        let mb = bytes as f32 / 1e6;
        println!("| {threads} | {files} | {mb:.0} | {best:.2} | {:.0} | {again:.2} s |", mb / best);
    }
}
