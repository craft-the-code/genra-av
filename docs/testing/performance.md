# Scan speed and memory

Genra promises to stay light (docs/strategy.md, "How we stay light"). This is how that is measured.

```bash
cargo run --release -p genra-av-core --example bench -- --yara <pack>/yara-<id>.yar <folder>...
```

The bench scans the folders from an empty cache with one, two and the default number of threads (best
of three), then again with every file remembered. For peak memory, run the command line under
`/usr/bin/time -l` (macOS) or `/usr/bin/time -v` (Linux).

## Numbers

24/12/2026, Apple M-series laptop with 10 cores, 3,941 clean files (335 MB) from developer tools: 1,200
Windows programs and libraries, 250 archives, 2,491 scripts. 3,097 YARA rules. The machine was busy with other
work, so compare the rows with each other, not with another day.

| Threads | Seconds | MB/s | Again, all remembered |
|---:|---:|---:|---:|
| 1 | 6.22 | 54 | 0.02 s |
| 2 | 3.20 | 105 | 0.03 s |
| 4 (default here) | 2.15 | 156 | 0.03 s |

Same files through the command line (one thread), processor time and peak memory:

| Version | Processor time | Peak memory |
|---|---:|---:|
| 0.4.0 checks (main, 23/12) | 5.7 to 6.1 s | 149 to 171 MB |
| Detection stream (0.5.0) | 6.2 to 6.5 s | 151 to 161 MB |

About 80 MB of the memory is the compiled YARA rules, whatever is scanned.

Not measured: an old office PC (4 GB, hard disk) and Windows, where opening a file also makes
Defender read it. The number of threads is half the processors, four at most, so a two-core machine
still scans with one.

## What keeps it bounded

| Limit | Where |
|---|---|
| 256 MB unpacked per archive, 4 GB and 20,000 entries per file with everything nested in it | `extract.rs`, `archive.rs` |
| 64 MB per packed entry, one entry in memory at a time | `archive.rs` |
| 128 MB for a 7z decoder | `sevenz.rs` |
| 1.5 s of matching YARA rules per file, archive entries included; unpacking does not count | `yara.rs` |
| One file over 16 MB at a time, whatever the number of threads | `scanner.rs` |
| Files over 100 MB: 256 pieces of 4 KB, only for programs | `large.rs` |
