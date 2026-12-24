#!/usr/bin/env python3
"""Keep a finished detection-report run in the repository: docs/detection/<date>.md and .json.

Usage: publish_report.py <run-id> [--repo craft-the-code/genra-av] [--out docs/detection]

Downloads the run's result artifacts with `gh` (scan results and the manifest: hashes, verdicts and
facts, never a sample), rebuilds the report with report.py, writes the Markdown and a small JSON of
the numbers (no per-sample list), and regenerates docs/detection/README.md, the index of every run
kept. Hoan's call (22/12/2026): the rate is published in the repository only; landing page and
social copy wait for 3 green weekly runs and his OK.
"""
import argparse
import importlib.util
import json
import os
import subprocess
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("report", os.path.join(HERE, "report.py"))
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)

INDEX_HEAD = """# Detection reports

One page per `detection-report` run worth keeping, written by `scripts/eval/publish_report.py`.
How the three rates differ, and why the first one is the target: [scripts/eval/report.py](../../scripts/eval/report.py)
and docs/roadmap.md, "Detection stream". Samples are the newest MalwareBazaar files per type on the
day of the run (about 20 per type); malware never leaves the GitHub runner. "New samples only" leaves out samples an
earlier run recorded facts of: checks are designed from those, so catching them proves little.

Not for marketing copy until three weekly runs in a row are green and Hoan says so (22/12/2026).

| Date | Time-split | Rules and heuristics alone | New samples only | With hash lists | False positives | Samples | Run |
|---|---:|---:|---:|---:|---:|---:|---|
"""


def summary(r: dict, run: str, date: str) -> dict:
    t = r["total"]
    return {
        "date": date,
        "run": run,
        "pack_published": r.get("pack_published", ""),
        "engine_committed": r.get("engine_committed", ""),
        "clean_pinned": r.get("clean_pinned", 0),
        "total": t,
        "by_type": r["by_type"],
        "clean": r["clean"],
        "false_positives": r["false_positives"],
        "clean_sources": r.get("clean_sources", 0),
        "clean_kinds": r.get("clean_kinds", {}),
        "false_positive_rules": r.get("false_positive_rules", {}),
    }


def index(out: str) -> str:
    rows = []
    for name in sorted(os.listdir(out), reverse=True):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(out, name), encoding="utf-8") as f:
            s = json.load(f)
        t = s["total"]
        fresh = report.pct(t.get("fresh_caught", 0), t.get("fresh", 0)) if s.get("pack_published") else "–"
        rows.append(
            f"| [{s['date']}]({s['date']}.md) | {fresh} | {report.pct(t['no_hash'], t['n'])} | {report.pct(t.get('new_no_hash', 0), t.get('new', 0))} | {report.pct(t['any'], t['n'])} "
            f"| {s['false_positives']} of {s['clean']} | {t['n']} | [run]({s['run']}) |"
        )
    return INDEX_HEAD + "\n".join(rows) + "\n"


def gh(args: list[str], tries: int = 4) -> str:
    """`gh` with a few retries: artifact downloads break on flaky networks."""
    for attempt in range(tries):
        r = subprocess.run(["gh", *args], capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout
        print(f"gh {args[0]} failed ({r.stderr.strip()[:200]}), attempt {attempt + 1} of {tries}")
        time.sleep(5 * (attempt + 1))
    raise SystemExit(f"gh {' '.join(args)} kept failing")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("run_id")
    ap.add_argument("--repo", default="craft-the-code/genra-av")
    ap.add_argument("--out", default=os.path.join(HERE, "..", "..", "docs", "detection"))
    ap.add_argument("--earlier", nargs="*", default=[], help="run ids whose samples the checks were designed from")
    a = ap.parse_args()
    meta = json.loads(gh(["run", "view", a.run_id, "-R", a.repo, "--json", "createdAt,url,conclusion"]))
    date = meta["createdAt"][:10]
    with tempfile.TemporaryDirectory() as tmp:
        names = json.loads(gh(["api", f"repos/{a.repo}/actions/runs/{a.run_id}/artifacts", "-q", "[.artifacts[].name]"]))
        for name in ("malware-results", "clean-results"):
            if name in names:
                # A failed download must stop here: a missing clean set would read as "0 false positives".
                gh(["run", "download", a.run_id, "-R", a.repo, "-n", name, "-D", tmp])
            elif name == "malware-results":
                raise SystemExit("the run has no malware results")
        known = None
        for run in a.earlier:
            d = os.path.join(tmp, f"earlier-{run}")
            gh(["run", "download", run, "-R", a.repo, "-n", "malware-results", "-D", d])
            known = (known or set()) | {s["sha256"] for s in report.load_manifest(os.path.join(d, "manifest.json"))[0]}
        clean = [os.path.join(tmp, f) for f in sorted(os.listdir(tmp)) if f.startswith("clean-") and f.endswith(".jsonl")]
        r = report.build(os.path.join(tmp, "malware.jsonl"), os.path.join(tmp, "manifest.json"), clean, known)
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, f"{date}.md"), "w", encoding="utf-8") as f:
        f.write(report.markdown(r, meta["url"]))
    with open(os.path.join(a.out, f"{date}.json"), "w", encoding="utf-8") as f:
        json.dump(summary(r, meta["url"], date), f, indent=1)
    with open(os.path.join(a.out, "README.md"), "w", encoding="utf-8") as f:
        f.write(index(a.out))
    print(f"wrote {date}.md, {date}.json and README.md in {os.path.normpath(a.out)}")


if __name__ == "__main__":
    main()
