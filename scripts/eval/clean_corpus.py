#!/usr/bin/env python3
"""The clean corpus beyond System32: public files ordinary Vietnamese offices download, pinned so
every run scans the same bytes. Standard library only (7-Zip on the PATH for .7z files).

  clean_corpus.py build [--out scripts/eval/clean-corpus.json]   (maintainer, needs `gh`)
  clean_corpus.py fetch <dir> [--list scripts/eval/clean-corpus.json]   (the detection-report runner)

`build` asks GitHub for the current release of each project in SOURCES and pins the Windows assets it
names by the SHA-256 GitHub publishes for them, and pins files from source repositories (PDF and
Office test files) by commit and Git blob hash. Rebuild it a few times a year; a changed list is a
new baseline, so note it in the next report.

`fetch` downloads every entry into <dir>/<source>/, refuses anything whose hash differs, and unpacks
zip and 7z archives next to themselves (the archive is kept too: both are what users have on disk).
Nothing here is run. Files over MAX_BYTES are left out of the list.

Why these: the false-positive check used to be System32 and generated Office files, all signed by
Microsoft or made by us. Real false positives come from unsigned freeware, installers (compressed
payloads look "packed"), PyInstaller and Go programs, PDFs with forms and JavaScript, and Office
files from other tools. Each source below brings one of those.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile

MAX_BYTES = 80 * 1024 * 1024
HERE = os.path.dirname(os.path.abspath(__file__))
LIST = os.path.join(HERE, "clean-corpus.json")

# (repo, regex for asset names to take). Signed and unsigned, installers and portable zips. Left out on
# purpose: tools some vendors flag as hacking or proxy tools (Ventoy, v2rayN), which would muddy the count.
RELEASES = [
    ("BurntSushi/ripgrep", r"x86_64-pc-windows-msvc\.zip$"),
    ("sharkdp/fd", r"x86_64-pc-windows-msvc\.zip$"),
    ("sharkdp/bat", r"x86_64-pc-windows-msvc\.zip$"),
    ("sharkdp/hyperfine", r"x86_64-pc-windows-msvc\.zip$"),
    ("junegunn/fzf", r"windows_amd64\.zip$"),
    ("jqlang/jq", r"^jq-windows-(amd64|i386)\.exe$"),
    ("mikefarah/yq", r"^yq_windows_amd64\.exe$"),
    ("cli/cli", r"windows_amd64\.(zip|msi)$"),
    ("rclone/rclone", r"windows-amd64\.zip$"),
    ("restic/restic", r"windows_amd64\.zip$"),
    ("syncthing/syncthing", r"windows-amd64-v[0-9.]+\.zip$"),
    ("caddyserver/caddy", r"windows_amd64\.zip$"),
    ("yt-dlp/yt-dlp", r"^yt-dlp(_x86)?\.exe$"),
    ("upx/upx", r"win64\.zip$"),
    ("PowerShell/PowerShell", r"win-x64\.(msi|zip)$"),
    ("PowerShell/Win32-OpenSSH", r"Win64\.(zip|msi)$"),
    ("git-for-windows/git", r"^Git-[0-9.]+-64-bit\.exe$|^PortableGit-[0-9.]+-64-bit\.7z\.exe$"),
    ("notepad-plus-plus/notepad-plus-plus", r"Installer\.x64\.exe$|portable\.x64\.zip$"),
    ("ShareX/ShareX", r"setup\.exe$|portable\.zip$"),
    ("keepassxreboot/keepassxc", r"Win64\.msi$|Win64\.zip$"),
    ("WinMerge/winmerge", r"x64-Setup\.exe$|x64-PerUser-Setup\.exe$"),
    ("HandBrake/HandBrake", r"x86_64-Win_GUI\.exe$"),
    ("flameshot-org/flameshot", r"win64\.msi$|win64\.zip$"),
    ("neovim/neovim", r"^nvim-win64\.(msi|zip)$"),
    ("alacritty/alacritty", r"portable\.exe$|installer\.msi$"),
    ("Genymobile/scrcpy", r"win64-v[0-9.]+\.zip$"),
    ("AutoHotkey/AutoHotkey", r"\.zip$|setup\.exe$"),
    ("ip7z/7zip", r"^7z[0-9]+-x64\.(exe|msi)$|^7z[0-9]+-extra\.7z$"),
    ("microsoft/terminal", r"x64\.zip$"),
    ("microsoft/PowerToys", r"PowerToysUserSetup-[0-9.]+-x64\.exe$"),
    ("pbatard/rufus", r"^rufus-[0-9.]+\.exe$|^rufus-[0-9.]+p\.exe$"),
    ("obsproject/obs-studio", r"Windows-x64-Installer\.exe$|Windows-x64\.zip$"),
    ("dbeaver/dbeaver", r"x86_64-setup\.exe$"),
    ("zealdocs/zeal", r"x64\.msi$|x64\.zip$"),
    ("qarmin/czkawka", r"windows.*\.zip$"),
    ("telegramdesktop/tdesktop", r"^tsetup-x64\.[0-9.]+\.exe$|^tportable-x64\.[0-9.]+\.zip$"),
    ("audacity/audacity", r"64bit\.(exe|zip)$"),
    ("Flow-Launcher/Flow.Launcher", r"Flow-Launcher-Setup\.exe$|Portable\.zip$"),
    ("lin-ycv/EverythingPowerToys", r"x64\.zip$"),
    ("hluk/CopyQ", r"setup\.exe$|\.zip$"),
    ("gerardog/gsudo", r"setup\.msi$|portable\.zip$"),
    ("JabRef/jabref", r"\.msi$"),
    ("Eugeny/tabby", r"setup-x64\.exe$|portable-x64\.zip$"),
]

# Source repositories with many real documents, pinned by commit: (repo, commit-ish, path prefix, extensions, limit).
TREES = [
    ("mozilla/pdf.js", "master", "test/pdfs/", (".pdf",), 400),
    ("apache/poi", "trunk", "test-data/document/", (".doc", ".docx", ".rtf"), 120),
    ("apache/poi", "trunk", "test-data/spreadsheet/", (".xls", ".xlsx", ".xlsb"), 160),
]


def gh(args: list[str]) -> str:
    for attempt in range(4):
        r = subprocess.run(["gh", *args], capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout
        time.sleep(3 * (attempt + 1))
    raise SystemExit(f"gh {' '.join(args)}: {r.stderr.strip()}")


def build(out: str) -> None:
    entries = []
    for repo, pattern in RELEASES:
        try:
            rel = json.loads(gh(["api", f"repos/{repo}/releases/latest"]))
        except SystemExit as e:
            print(f"{repo}: {e}", file=sys.stderr)
            continue
        took = 0
        for a in rel.get("assets", []):
            if not re.search(pattern, a["name"]) or a["size"] > MAX_BYTES or not str(a.get("digest", "")).startswith("sha256:"):
                continue
            entries.append({
                "source": repo.split("/")[1].lower(),
                "name": a["name"],
                "url": a["browser_download_url"],
                "sha256": a["digest"].split(":", 1)[1],
                "size": a["size"],
                "origin": f"{repo}@{rel['tag_name']}",
            })
            took += 1
        print(f"{repo} {rel.get('tag_name')}: {took}", file=sys.stderr)
    for repo, ref, prefix, exts, limit in TREES:
        commit = json.loads(gh(["api", f"repos/{repo}/commits/{ref}"]))["sha"]
        tree = json.loads(gh(["api", f"repos/{repo}/git/trees/{commit}?recursive=1"]))
        took = 0
        for t in sorted(tree["tree"], key=lambda t: t["path"]):
            p = t["path"]
            if t["type"] != "blob" or not p.startswith(prefix) or not p.lower().endswith(exts) or t.get("size", 0) > MAX_BYTES:
                continue
            entries.append({
                "source": repo.split("/")[1].lower().replace(".", ""),
                "name": p[len(prefix):].replace("/", "_"),
                "url": f"https://raw.githubusercontent.com/{repo}/{commit}/{p}",
                "git_blob": t["sha"],
                "size": t.get("size", 0),
                "origin": f"{repo}@{commit[:12]}",
            })
            took += 1
            if took >= limit:
                break
        print(f"{repo} {prefix}: {took}", file=sys.stderr)
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"built": time.strftime("%Y-%m-%d"), "max_bytes": MAX_BYTES, "files": entries}, f, indent=1)
        f.write("\n")
    print(f"{len(entries)} files, {sum(e['size'] for e in entries) / 1e6:.0f} MB", file=sys.stderr)


def git_blob(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def download(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "genra-av-ci"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except Exception:  # noqa: BLE001 - retried, then raised
            if attempt == 3:
                raise
            time.sleep(5 * (attempt + 1))
    raise RuntimeError("unreachable")


def safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._+-]", "_", name)[:120] or "file"


def unpack(path: str) -> None:
    dest = path + ".d"
    try:
        if zipfile.is_zipfile(path) and not path.lower().endswith((".docx", ".xlsx", ".xlsb", ".pptx")):
            with zipfile.ZipFile(path) as z:
                for info in z.infolist():
                    # Only plain relative names; anything else is skipped, never written.
                    if info.is_dir() or info.filename.startswith(("/", "\\")) or ".." in info.filename.replace("\\", "/").split("/"):
                        continue
                    target = os.path.join(dest, *[safe(p) for p in info.filename.replace("\\", "/").split("/")])
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with z.open(info) as src, open(target, "wb") as out:
                        shutil.copyfileobj(src, out)
        elif path.lower().endswith(".7z") and shutil.which("7z"):
            subprocess.run(["7z", "x", "-y", f"-o{dest}", path], capture_output=True, timeout=600)
    except (zipfile.BadZipFile, OSError, subprocess.SubprocessError) as e:
        print(f"could not unpack {path}: {e}", file=sys.stderr)


def fetch(out: str, listing: str) -> None:
    with open(listing, encoding="utf-8") as f:
        files = json.load(f)["files"]
    ok = bad = 0
    for e in files:
        d = os.path.join(out, safe(e["source"]))
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, safe(e["name"]))
        try:
            data = download(e["url"])
        except Exception as err:  # noqa: BLE001 - one missing file must not stop the corpus
            print(f"skip {e['name']}: {err}", file=sys.stderr)
            bad += 1
            continue
        good = (hashlib.sha256(data).hexdigest() == e["sha256"]) if "sha256" in e else (git_blob(data) == e.get("git_blob"))
        if not good:
            print(f"skip {e['name']}: hash differs from the pinned one", file=sys.stderr)
            bad += 1
            continue
        with open(path, "wb") as f:
            f.write(data)
        unpack(path)
        ok += 1
    n = sum(len(fs) for _, _, fs in os.walk(out))
    print(f"clean corpus: {ok} pinned files fetched, {bad} skipped, {n} files on disk", file=sys.stderr)


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--out", default=LIST)
    f = sub.add_parser("fetch")
    f.add_argument("dir")
    f.add_argument("--list", default=LIST)
    a = ap.parse_args()
    if a.cmd == "build":
        build(a.out)
    else:
        fetch(a.dir, a.list)


if __name__ == "__main__":
    main()
