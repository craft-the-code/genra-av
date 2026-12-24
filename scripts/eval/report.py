#!/usr/bin/env python3
"""Turn `genra-av scan --json` output into the detection report. Standard library only.

Usage: report.py --malware <scan.jsonl> --manifest <manifest.json> [--clean <scan.jsonl> ...]
                 [--json out.json] [--markdown out.md] [--run <url>]

Three rates, most honest first (docs/roadmap.md, "Detection stream"):

1. **Time-split**: of the samples MalwareBazaar first saw *after* the rule pack was built, how many
   were caught by anything. A hash list only counts here when it was genuinely ahead (a sample
   another feed listed before MalwareBazaar had it). This is the rate the 80 % target means.
2. **Rules and heuristics alone**: every sample, caught by something other than a hash list. The
   checks are designed from earlier reports' misses, so the same rate is also given on samples first
   seen after the engine's commit: those cannot have shaped it. A rate measured on the samples a
   check was designed from is not evidence that the check works.
3. **With hash lists**: every sample, caught by anything. An upper bound: the lists are built from
   MalwareBazaar, the same source as the samples.

Per file type the table also gives the YARA share (rule ids `yara.*`) and what was rated malware.
On a run with `scan --defender` (Windows), Defender's findings (`defender.*`) are left out of every
column but the last, which counts the samples Genra called only suspicious and Defender raised.

Missed samples (nothing but possibly a hash list caught them) are grouped by type with a short shape
from their facts (`genra-av facts`, recorded by fetch_malware.py), and listed in full in --json, so
the next heuristic can be designed from what misses look like.

Clean results count false positives: any file rated suspicious or malware, listed by rule; the
YARA rules among them are listed once more by name, ready for rules/yara-disabled.json.
Prints Markdown (for the job summary); --markdown writes it to a file too; --json the numbers.
"""
import argparse
import collections
import datetime
import json
import os

COLUMNS = ("n", "scanned", "any", "no_hash", "yara", "malware", "defender", "fresh", "fresh_caught", "unseen", "unseen_no_hash", "new", "new_no_hash")


def rows(path: str):
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("{"):
                yield json.loads(line)


def serious(f: dict) -> bool:
    return f.get("severity") in ("suspicious", "malware")


def when(s: str) -> datetime.datetime | None:
    """MalwareBazaar's "2026-12-21 10:12:03" (UTC) or the pack's "2026-12-22T00:47:05Z"."""
    s = (s or "").strip().replace("T", " ").rstrip("Z")
    try:
        return datetime.datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def load_manifest(path: str) -> tuple[list[dict], str, str]:
    """The manifest is a plain list before 22/12/2026, an object with the pack's time since."""
    with open(path, encoding="utf-8") as f:
        m = json.load(f)
    if isinstance(m, list):
        return m, "", ""
    return m.get("samples", []), m.get("pack_published", ""), m.get("engine_committed", "")


def shape(facts: dict | None) -> str:
    """A few words on what a sample is, from its facts: enough to group misses."""
    if not facts:
        return "no facts"
    m = facts.get("magic", "?")
    if m == "pe" and facts.get("pe"):
        p = facts["pe"]
        bits = ["dll" if p.get("dll") else "exe"]
        if p.get("dotnet"):
            bits.append(".NET" + (f" {p['dotnet_obfuscator']}" if p.get("dotnet_obfuscator") else ""))
        if p.get("installer"):
            bits.append(p["installer"])
        elif p.get("packer"):
            bits.append(p["packer"])
        elif p.get("packed_ratio", 0) >= 0.5:
            bits.append("packed")
        elif p.get("random_ratio", 0) >= 0.5:
            bits.append("random" + (" (known formats)" if p.get("compressed_formats") else ""))
        if p.get("autoit"):
            bits.append("AutoIt")
        if p.get("embedded_program"):
            bits.append("carries a program")
        if p.get("signed"):
            bits.append("signature altered" if p.get("signature_altered") else "signed")
        if p.get("overlay", 0) > 0 and not p.get("installer"):
            bits.append("overlay")
        return "pe " + ", ".join(bits)
    entries = facts.get(m) if m in ("zip", "rar") else facts.get("archive")
    if entries:
        inner = sorted({(e["name"].rsplit(".", 1)[-1].lower() if "." in e["name"] else "-") for e in entries})
        locked = any(e.get("encrypted") for e in entries)
        return f"{m} of {'/'.join(inner[:4])}" + (" (locked)" if locked else "")
    if facts.get("vba"):
        v = facts["vba"]
        words = (v.get("auto_exec", [])[:2] + v.get("reaches_out", [])[:3]) or ["no telling words"]
        return f"{m} with VBA" + (" (unreadable)" if v.get("unreadable") else "") + ": " + ", ".join(words)
    if facts.get("msi"):
        i = facts["msi"]
        told = (facts.get("text") or {}).get("tokens", [])[:4]
        return f"msi, actions {'/'.join(i.get('actions', {})) or 'none'}" + (", remote agent" if i.get("remote_agent") else "") + (f", {', '.join(told)}" if told else "")
    if m == "text" and facts.get("text"):
        t = facts["text"]
        return "text " + (", ".join(t.get("tokens", [])[:5]) or "no telling words") + (f", token {t['longest_token']}" if t.get("longest_token", 0) > 1000 else "")
    return m


KINDS = {
    "programs": "exe scr com cpl sys ocx",
    "libraries": "dll mui winmd",
    "installers": "msi msix msp cab",
    "archives": "zip 7z rar tar tgz gz jar iso img",
    "scripts": "ps1 psm1 psd1 bat cmd vbs vbe js jse wsf hta",
    "documents": "doc docx docm xls xlsx xlsm xlsb rtf ppt pptx",
    "PDF": "pdf",
    "shortcuts": "lnk url",
}


def pinned_source(path: str) -> str:
    """The corpus source a clean file came from ("winget-unikey.unikey", "poi"), if any."""
    p = path.replace("\\", "/")
    return p.split("/pinned/", 1)[1].split("/", 1)[0] if "/pinned/" in p else ""


def listed_sources() -> int:
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "clean-corpus.json"), encoding="utf-8") as f:
            return len({e["source"] for e in json.load(f)["files"]})
    except (OSError, ValueError, KeyError):
        return 0


def clean_kind(path: str) -> str:
    ext = path.rsplit(".", 1)[-1].lower() if "." in os.path.basename(path.replace("\\", "/")) else ""
    return next((k for k, exts in KINDS.items() if ext in exts.split()), "other")


def build(malware: str, manifest_path: str, clean: list[str], known: set[str] | None = None) -> dict:
    """`known`: samples earlier runs recorded facts of, so ones the checks may have been designed from."""
    samples, published, committed = load_manifest(manifest_path)
    pack_time, engine_time = when(published), when(committed)
    info = {m["sha256"]: m for m in samples}
    # Denominators come from what was downloaded, not from what got scanned: a sample that failed
    # to unpack or was too large to read counts as "not scanned", never silently disappears.
    by_type = collections.defaultdict(lambda: dict.fromkeys(COLUMNS, 0))
    for m in samples:
        by_type[m["type"]]["n"] += 1
        seen = when(m.get("first_seen", ""))
        if pack_time and seen and seen > pack_time:
            by_type[m["type"]]["fresh"] += 1
        if engine_time and seen and seen > engine_time:
            by_type[m["type"]]["unseen"] += 1
        if known is not None and m["sha256"] not in known:
            by_type[m["type"]]["new"] += 1
    missed_families = collections.Counter()
    misses = []
    asked_defender = False
    for r in rows(malware):
        # The CLI on Windows writes backslashes; this script may run elsewhere.
        t = os.path.basename(os.path.dirname(r["path"].replace("\\", "/"))) or "?"
        s = by_type[t]
        s["scanned"] += 1
        m = info.get(r.get("sha256", ""), {})
        everything = [f for f in r.get("findings", []) if serious(f)]
        is_defender = lambda f: f["rule"].startswith("defender.")  # noqa: E731
        asked_defender |= any(is_defender(f) for f in r.get("findings", []))
        found = [f for f in everything if not is_defender(f)]
        if not any(f.get("severity") == "malware" for f in found) and any(is_defender(f) and f.get("severity") == "malware" for f in everything):
            s["defender"] += 1
        no_hash = any(not f["rule"].startswith("hash.") for f in found)
        seen = when(m.get("first_seen", ""))
        if found:
            s["any"] += 1
            if pack_time and seen and seen > pack_time:
                s["fresh_caught"] += 1
        if no_hash:
            s["no_hash"] += 1
            if known is not None and r.get("sha256", "") not in known:
                s["new_no_hash"] += 1
            if engine_time and seen and seen > engine_time:
                s["unseen_no_hash"] += 1
        if any(f["rule"].startswith("yara.") for f in found):
            s["yara"] += 1
        if any(f.get("severity") == "malware" for f in found):
            s["malware"] += 1
        if not no_hash:
            missed_families[m.get("family") or "(no family)"] += 1
            misses.append({
                "sha256": r.get("sha256", ""),
                "type": t,
                "family": m.get("family", ""),
                "tags": m.get("tags", []),
                "hash_only": bool(found),
                "shape": shape(m.get("facts")),
                "facts": m.get("facts"),
            })

    fp = []
    clean_n = pinned_n = 0
    sources = set()
    kinds = collections.defaultdict(lambda: {"n": 0, "pinned": 0, "flagged": 0})
    for path in clean:
        for r in rows(path):
            clean_n += 1
            pinned = "/pinned/" in r["path"].replace("\\", "/")
            pinned_n += pinned
            if pinned:
                sources.add(pinned_source(r["path"]))
            kind = kinds[clean_kind(r["path"])]
            kind["n"] += 1
            kind["pinned"] += pinned
            found = [f["rule"] for f in r.get("findings", []) if serious(f)]
            if found:
                kind["flagged"] += 1
                fp.append((r["path"], found))
    total = {k: sum(s[k] for s in by_type.values()) for k in COLUMNS}
    yara_fp = collections.Counter(r.split("@")[0][len("yara."):] for _, rules in fp for r in rules if r.startswith("yara."))
    fp_rules = collections.Counter(r.split("@")[0] for _, rules in fp for r in set(rules))
    return {
        "by_type": dict(by_type),
        "total": total,
        "defender": asked_defender,
        "naming": "sha256.type",
        "pack_published": published,
        "engine_committed": committed,
        "clean": clean_n,
        "clean_pinned": pinned_n,
        "clean_sources": len(sources),
        "clean_sources_listed": listed_sources(),
        "clean_kinds": {k: dict(v) for k, v in sorted(kinds.items())},
        "false_positives": len(fp),
        "false_positive_files": fp[:200],
        "false_positive_rules": dict(fp_rules),
        "yara_false_positive_rules": dict(yara_fp),
        "missed_families": dict(missed_families.most_common(30)),
        "misses": misses,
    }


def pct(x: int, n: int) -> str:
    return f"{100 * x / n:.0f} %" if n else "–"


def markdown(r: dict, run: str = "") -> str:
    out = []
    p = out.append
    total, by_type = r["total"], r["by_type"]
    p("## Genra AV detection report\n")
    if run:
        p(f"Run: {run}\n")
    if r.get("pack_published"):
        p(f"- **Time-split rate: {pct(total['fresh_caught'], total['fresh'])}** of {total['fresh']} samples first seen after the pack was built ({r['pack_published']}).")
    else:
        p("- Time-split rate: not measured (the manifest has no pack time; runs before 22/12/2026).")
    p(f"- **Rules and heuristics alone: {pct(total['no_hash'], total['n'])}** of {total['n']} samples.")
    if r.get("engine_committed"):
        p(f"  On samples first seen after this engine was committed ({r['engine_committed']}): **{pct(total['unseen_no_hash'], total['unseen'])}** of {total['unseen']}. The rest may include samples the checks were designed from.")
    if total.get("new"):
        p(f"  **On samples no earlier run had: {pct(total['new_no_hash'], total['new'])}** of {total['new']}. The checks were designed from the others, so this is the figure to judge them by.")
    p(f"- With hash lists: {pct(total['any'], total['n'])} (upper bound: the lists and the samples both come from MalwareBazaar).")
    p(f"- False positives: **{r['false_positives']}** of {r['clean']} clean files" + (f", {r['clean_pinned']} of them from the pinned public corpus.\n" if r.get("clean_pinned") else " (the pinned public corpus was not among them).\n"))
    got, listed = r.get("clean_sources", 0), r.get("clean_sources_listed", 0)
    if got and got < listed * 0.8:
        # The scan ended early or the downloads failed: "0 false positives" would then say little.
        p(f"  **Only {got} of the corpus' {listed} sources were scanned: this count of false positives is not the whole corpus.**\n")
    asked = r["defender"]
    extra = " Raised to malware by Defender |" if asked else ""
    p("| File type | Samples | Not scanned | First seen after the pack | Caught of those | Caught without hash lists | Caught | By YARA rules | Rated malware |" + extra)
    p("|---|---:|---:|---:|---:|---:|---:|---:|---:|" + ("---:|" if asked else ""))
    for t in sorted(by_type):
        s = by_type[t]
        d = f" {pct(s['defender'], s['n'])} |" if asked else ""
        p(f"| {t} | {s['n']} | {s['n'] - s['scanned']} | {s['fresh']} | {pct(s['fresh_caught'], s['fresh'])} | {pct(s['no_hash'], s['n'])} | {pct(s['any'], s['n'])} | {pct(s['yara'], s['n'])} | {pct(s['malware'], s['n'])} |{d}")
    s = total
    d = f" **{pct(s['defender'], s['n'])}** |" if asked else ""
    p(f"| **all** | **{s['n']}** | **{s['n'] - s['scanned']}** | **{s['fresh']}** | **{pct(s['fresh_caught'], s['fresh'])}** | **{pct(s['no_hash'], s['n'])}** | **{pct(s['any'], s['n'])}** | **{pct(s['yara'], s['n'])}** | **{pct(s['malware'], s['n'])}** |{d}")
    if asked:
        p("\nWindows Defender was asked about the samples Genra called suspicious (programs, scripts, shortcuts,")
        p("disk images and archives, as in the app); every other column is Genra alone. Real-time protection was")
        p("off on the runner: on a user's machine it would already catch many of these when Genra reads them, so")
        p("the last column is an upper bound on what this layer adds.")
    p("\nPercentages are of samples downloaded: one that failed to unpack counts as missed.")
    misses = r.get("misses", [])
    if misses and not any(m.get("facts") for m in misses):
        p("\nNo facts were recorded for the missed samples (runs before 22/12/2026).")
    elif misses:
        p("\n### What the rules and heuristics missed\n")
        p("Shapes from `genra-av facts` (no content). \"hash only\" means a hash list still caught it.\n")
        groups = collections.defaultdict(collections.Counter)
        for m in misses:
            groups[m["type"]][m["shape"] + (" (hash only)" if m["hash_only"] else "")] += 1
        for t in sorted(groups):
            p(f"- **{t}**: " + "; ".join(f"{k} ×{v}" for k, v in groups[t].most_common(6)))
    if r.get("missed_families"):
        p("\nMost-missed families: " + ", ".join(f"{k} ({v})" for k, v in list(r["missed_families"].items())[:10]))
    p(f"\nClean files scanned: {r['clean']}; false positives: **{r['false_positives']}**.")
    if r.get("clean_kinds"):
        p("\n| Clean files | Scanned | From the pinned corpus | Wrongly flagged |")
        p("|---|---:|---:|---:|")
        for k, v in r["clean_kinds"].items():
            p(f"| {k} | {v['n']} | {v['pinned']} | {v['flagged']} |")
    if r.get("false_positive_rules"):
        p("\nWrongly flagged, by rule:\n")
        examples = {}
        for path, rules in r.get("false_positive_files", []):
            for rule in rules:
                examples.setdefault(rule.split("@")[0], []).append(path)
        for rule, n in sorted(r["false_positive_rules"].items(), key=lambda kv: -kv[1]):
            p(f"- **{rule}** ({n}): " + ", ".join(f"`{x}`" for x in examples.get(rule, [])[:5]))
    if r.get("yara_false_positive_rules"):
        p("\nYARA rules that matched clean files (add to rules/yara-disabled.json):")
        for name, n in sorted(r["yara_false_positive_rules"].items(), key=lambda kv: -kv[1]):
            p(f"- `{name}` ({n})")
    return "\n".join(out) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--malware", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--clean", action="append", default=[])
    ap.add_argument("--json")
    ap.add_argument("--markdown")
    ap.add_argument("--run", default="")
    a = ap.parse_args()
    r = build(a.malware, a.manifest, a.clean)
    md = markdown(r, a.run)
    print(md, end="")
    if a.markdown:
        with open(a.markdown, "w", encoding="utf-8") as f:
            f.write(md)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(r, f, indent=1)


if __name__ == "__main__":
    main()
