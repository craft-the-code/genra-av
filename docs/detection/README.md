# Detection reports

One page per `detection-report` run worth keeping, written by `scripts/eval/publish_report.py`.
How the three rates differ, and why the first one is the target: [scripts/eval/report.py](../../scripts/eval/report.py)
and docs/roadmap.md, "Detection stream". Samples are the newest MalwareBazaar files per type on the
day of the run (about 20 per type); malware never leaves the GitHub runner. "New samples only" leaves out samples an
earlier run recorded facts of: checks are designed from those, so catching them proves little.

Not for marketing copy until three weekly runs in a row are green and Hoan says so (22/12/2026).

| Date | Time-split | Rules and heuristics alone | New samples only | With hash lists | False positives | Samples | Run |
|---|---:|---:|---:|---:|---:|---:|---|
| [2026-12-24](2026-12-24.md) | 20 % | 59 % | 35 % | 89 % | 11 of 102117 | 400 | [run](https://github.com/craft-the-code/genra-av/actions/runs/51490700519) |
| [2026-12-23](2026-12-23.md) | 25 % | 58 % | 31 % | 88 % | 4 of 27021 | 400 | [run](https://github.com/craft-the-code/genra-av/actions/runs/51406719420) |
| [2026-12-22](2026-12-22.md) | 5 % | 26 % | – | 85 % | 0 of 24910 | 400 | [run](https://github.com/craft-the-code/genra-av/actions/runs/51006825199) |
| [2026-12-21](2026-12-21.md) | – | 26 % | – | 89 % | 0 of 24928 | 380 | [run](https://github.com/craft-the-code/genra-av/actions/runs/50780627046) |
| [2026-12-07](2026-12-07.md) | – | 23 % | – | 71 % | 0 of 24888 | 380 | [run](https://github.com/craft-the-code/genra-av/actions/runs/47829017176) |
