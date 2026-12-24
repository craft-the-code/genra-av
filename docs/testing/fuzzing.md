# Fuzzing the parsers

Genra reads files that attackers write. Every reader of untrusted bytes has a fuzz target in
[`fuzz/`](../../fuzz), run with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer,
nightly toolchain). The directory is outside the main workspace so stable builds never need nightly.

| Target | What it reaches |
|---|---|
| `scan` | The whole engine on one file, as the app reads it; the first byte picks the file name, so the checks that read the extension run too. Also `genra-av facts`. |
| `office` | OLE2 and OOXML: VBA extraction (MS-OVBA, nested packages, remote templates, XLM) and the cleaner that rewrites the file. |
| `pe` | The Windows program reader: headers, sections, imports, resources, signature digest, overlay; and the checks on programs. |
| `ovba` | MS-OVBA decompression and the `dir` stream's module records. |
| `lnk` | Windows shortcuts. |
| `iso` | Disk images: the ISO 9660 / Joliet directory walk and each entry's range. |
| `pdf` | PDF action counting, `#xx`-escaped names and Flate object streams. |
| `rar` | RAR 4 and 5 headers, and the ranges of entries stored without compression. |
| `sevenz` | 7z headers and every block's decoder, under the scanner's memory limit. |
| `cabinet` | Cabinet headers and the stored, MSZIP and LZX blocks. |
| `tar` | tar entries and their ranges; gzip. |
| `msi` | Windows installers: the string pool, the tables that say what runs, the files carried. |
| `rtf` | RTF objects (hex between control words), and the equations and links inside OLE2 files. |

## Run

```bash
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run scan seeds/scan -- -max_total_time=600 -rss_limit_mb=2048
```

`seeds/<target>/` holds starting files written by the unit-test builders (`cargo test -p genra-av-core
--lib write_fuzz_seeds -- --ignored`), so the fuzzer starts inside each format instead of guessing
magic numbers. libFuzzer keeps what it finds new in `corpus/` (ignored by Git).

Without nightly, the same targets build on the pinned stable compiler, with coverage guidance and
overflow checks but no AddressSanitizer (the readers have no `unsafe` code, so panics, hangs and
memory growth are what matters). The linker argument is for macOS: `sevenz-rust2` also builds a
shared library, which finds the coverage hooks only once the fuzzer loads it:

```bash
cd fuzz
RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
  -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
  -Cdebug-assertions -Coverflow-checks -Clink-arg=-Wl,-undefined,dynamic_lookup" cargo build --release --target aarch64-apple-darwin
mkdir -p corpus/scan
target/aarch64-apple-darwin/release/scan corpus/scan seeds/scan -max_total_time=600 -rss_limit_mb=2048 -timeout=15
```

## A crash

1. `cargo +nightly fuzz fmt <target> artifacts/<target>/crash-...` shows the input; minimise it with
   `cargo +nightly fuzz tmin <target> artifacts/<target>/crash-...`.
2. Fix the reader. Every offset is checked against the file, every count has a cap, and a part that
   cannot be read ends that part of the reading, never the scan (an unreadable Office file is reported
   as unreadable, never as clean).
3. Copy the minimised input to `fuzz/regressions/<target>/` with a name saying what it was.
   `crates/core/tests/fuzz_replay.rs` replays seeds and regressions (and their prefixes) in the
   ordinary `cargo test` on stable, so the fix stays fixed on every pull request.

## In CI

Not run in CI yet: a scheduled job needs a workflow change, which Hoan pushes over SSH. Until then,
run the targets by hand before a release that touches a reader.
