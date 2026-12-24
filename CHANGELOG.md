# Changelog

All notable changes are listed here, newest first. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/). Each GitHub Release copies its section.

## [Unreleased]

## [0.5.0] - 2026-12-24

### Added
- Windows programs judged by their shape (detection stream). Suspicious, whoever made them: a
  signature that belongs to another file or a program changed after signing, and a program padded
  with tens of megabytes of nothing. Suspicious when unsigned: a program that claims a publisher who
  always signs (Google, Adobe, Zoom, VNG...), one named like paperwork, code scrambled with
  ConfuserEx, a protector (VMProtect, Themida...) with no maker named, a small wrapper around another
  program, code injection with no maker named, and a file that is mostly encrypted data nothing
  explains. UPX, Go, PyInstaller, AutoIt and installers are left alone.
- Documents that run code without macros (detection stream, #48): an RTF reader for embedded
  objects (`.rtf`, and `.doc` files that are really RTF), the RTF and OLE parts of `.docx`/`.xlsx`
  files, and the objects in Office 97-2003 files. Suspicious: an Equation Editor object that holds
  no well-formed equation (CVE-2017-11882), an object that loads from a web address (OLE2Link,
  CVE-2017-0199), an embedded program, an object that refreshes itself on open. Real equations and
  links to files on the computer or an office server are left alone.
- Archives: 7z, cabinet (.cab), tar and gzip are unpacked and scanned like zip files, and an archive
  inside an archive is opened four levels deep (two before), all on the existing byte budget plus a
  cap of 20,000 entries. Entries are unpacked one at a time, so memory stays at the largest one.
- Windows installers (.msi): the tables that say what runs during the installation, the programs it
  uses, and every installed file in its cabinets under its real name. Suspicious: a command or
  script that fetches and runs code or hides it, and an unattended remote-control agent
  (ScreenConnect Client, Atera, Action1...; also as an .exe, signed or not), since whoever built the
  package can then control the computer without asking. TeamViewer, AnyDesk and UltraViewer are not
  flagged. Installers are no longer mistaken for Office files with unreadable macros.
- RAR archives (4 and 5) and disk images (.iso, .img). File names are listed; what is stored without
  compression is scanned like a zip's entries. Compressed RAR entries are judged by name only (RAR's
  decoder is not open source).
- What entries say together. Suspicious: a program named like paperwork, a locked archive holding a
  program, an archive or image that holds nothing but a script or shortcut, something to click beside
  a hidden program or library, a program in a folder named like Windows' own system folders, and a
  signed program next to an unsigned library it loads when the library poses as a Windows one or the
  program was renamed.
- PDF actions, counted like pdfid with `#xx` names decoded and compressed object streams opened.
  Suspicious: Launch of a program, JavaScript that runs on open with no form to serve (printing
  alone is fine), an attached program or script, and disguised action names.
- Scripts the older check let through (measured 22/12). Suspicious: Windows Script Host downloaders
  that save what they fetch, WSH code built from character codes or one huge string before it runs,
  PowerShell loading a .NET program from decoded or downloaded bytes, Defender exclusions for the
  places malware lives (temp, AppData, Public, a whole drive), and batch files starting hidden or
  encoded PowerShell commands or fetching code with certutil or mshta. Everyday admin forms of the
  same commands (a hidden scheduled script, an exclusion for one program's folder, asking for
  administrator rights through mshta) are left alone.
- More script and shortcut shapes, from the recorded facts of what 22/12 missed. Suspicious: a script
  that is nearly all encoded data or has a program pasted behind it, VBScript spelled out in
  character codes, one line of tens of thousands of characters, a script that writes a file it
  carries and starts it, a script that starts PowerShell with fetched or hidden code, a batch file
  spelled letter by letter, instructions read from a blockchain contract, and shortcuts that start
  the command processor through another program, open a library from another computer, or name their
  target only in the environment block.
- PDF: a document of one to three pages that links straight to a program, or to a bare IP address.
- Macros that reach Windows through management objects or direct calls, not only through `Shell`.
- Hash feeds (ADR 0004, 1b): URLhaus payloads with a named family and ThreatFox SHA-256 IOCs at
  confidence 75 or more join the untrusted ("Đáng ngờ") hash list on each rule-pack run
  (`scripts/abusech_feeds.py`, optional per feed). The trusted list is still graded from MalwareBazaar only.
- Online lookup by hash prefix (ADR 0004 step 5), **built but switched off** (`lookup::AVAILABLE = false`)
  until the privacy policy change ships (draft in `docs/legal/online-lookup.md`): backend
  `GET /v1/lookup/<5 hex>` over a `known_bad` table (migration 0002, loaded by
  `scripts/known-bad-sql.py`, cached by Cloudflare, nothing stored about the asker); the app sends only
  the prefix for files nothing flagged (checked by hand or by the guard), matches on the machine, and
  a match is "Đáng ngờ" (`hash.online`), never moved automatically. Setting `online_lookup`, on by default.

- "Bỏ qua, đừng báo nữa" on a suspicious file, and after taking a file back from quarantine: Genra
  leaves that exact content alone from then on, and checks it again if it changes. The list stays on
  the computer and is shown in Cài đặt. A file rated malware can only be trusted after it was
  quarantined and taken back; the folder guard leaves a file just taken back where it is, and says so.
  A trusted file that is later found to be malware is reported again.
- Advice for the kind of file at hand (a program, a shortcut, an archive, a remote-control tool)
  instead of macro advice for everything, names for every kind of finding in both languages, and a
  note on "An toàn" when part of an archive could not be looked at (too large, too many files, too
  deep, damaged, or a compressed RAR entry, which is judged by name only).

### Changed
- Scans use several threads (half the processors, four at most), so a folder is read about three times
  faster on a computer with eight or more; findings keep their order, "Dừng" now stops between files
  instead of between folders, and files over 16 MB are read one at a time so memory does not grow.
  Pictures, fonts and compiled Java inside zip files are only looked at by their first bytes.
- An archive or disk image is never moved without asking because of a file inside it, whoever found it
  (a rule, a hash list, YARA or Windows Defender): a backup must not disappear for one old workbook.
- One file, everything inside it included, takes at most a minute; a result cut short is said and tried
  again at the next scan.
- Programs over the size limit are no longer skipped unseen: one that is mostly padding is read
  without it and reported. Large installers are still "not checked".
- The false-positive check scans 1,615 pinned public files (724 before): 86 packages from
  Microsoft's public list, among them UniKey, UltraViewer and Cốc Cốc, 645 Windows scripts, and
  archives in odd formats. The detection report lists clean files by kind and false positives by rule.
- "Máy an toàn" is said only when a scan of the usual places finished, every file it met could be checked
  and the computer's health is in order. Defender's protection switched off now leads the overview;
  health items without a one-press fix count as things to look at.
- Files and folders a scan could not check (no permission, locked, too large, out of time) are counted,
  listed and kept in the history instead of being passed over. A file Genra could only partly look at,
  password-protected Office documents included, is no longer called safe, alone or in a scan.
- What was found waits until something is done about it or the file is gone: finds of the folder guard and
  of single checks too, also after a restart, and files taken back. Before, only a scan's finds were kept.
- A suspicious file is amber everywhere and never cleaned from the overview: the plan is shown first, with
  "Bỏ qua, đừng báo nữa" beside it. Sure malware is listed first, and the done screen leads to the next file.
- The ready-made message to a sender says "infected" for sure malware only; for a suspicious file it asks
  whether they sent it. Getting malware back from quarantine asks once more, and says not to open it.
- Several files dropped together, or picked together in File Explorer, are all checked and listed, the ones
  that need you first. A folder dropped on the window is scanned.
- A notification about a found file opens the window on that file when clicked. While files wait, the tray icon
  has a red dot and its menu a way to them, for notifications that were missed.
- The first start says what Genra switched on by itself (the folder guard, starting with the computer) and
  where to change it. The overview's tip names the right-click entry where it exists.
- Failures are said in plain words with what to do; the system's own message is under "Chi tiết kỹ thuật".

### Fixed
- The window redraws only what changed. During a scan it used to replace every button eight times a second:
  a press on "Dừng" could be lost, and the first scan's progress bar never seemed to move.
- Dragging a file across the window no longer closes the result on screen or ends a repair that waits for
  Excel. Files brought in meanwhile are kept for after it, and the wait can be left with "Để sau".
- Long file names are cut in the middle: the end (`.pdf.exe`) is what gives a disguise away. They no longer
  push the result off the screen.
- Checking many files no longer pushes older undo entries out of the history.
- A program or script moved to quarantine is no longer reported as "cleaned, your data is unchanged", and one
  Windows would not let go of is not reported as dealt with.
- A repair that failed and could not be put back offers its "Hoàn tác" on the screen and in the history.
- Files cleaned under another name, or moved aside by "Dọn sạch giúp tôi", are not listed as waiting again
  after Genra restarts.
- False positives of 0.4.0 checks: bundled web and Node code called "hidden code" (a `.js` now has to
  talk to Windows Script Host), modules named like `iterator.zip.js`, scripts that install software
  from its maker's own site, and Java archives called "macros that cannot be read".
- A mounted macOS disk image (a `.dmg`, often an installer) no longer counts as a USB drive for the
  folder guard and the quick scan: `diskutil` reports it as external and removable, `Protocol: Disk Image` now rules it out.
- Uninstalling removes what Genra wrote for the user: the MSI now removes the Explorer entry
  (`windows/cleanup.wxs`), and both installers remove the "Mở cùng máy" login item on a real
  uninstall (not during an update, which would switch it off for good).

## [0.4.0] - 2026-12-01

### Added
- "Tổng quan" (mock 2): three numbers under the band, files the last finished scan checked, files
  quarantined in the last 7 days, repairs still undoable (with the days left on the oldest), and a
  "Sức khoẻ máy" card with up to four health items and a link to "Máy của bạn" while nothing is
  found.
- Sidebar (mock 1): a red dot on "Máy của bạn" while a health fix or a bad startup item waits.

- Folder guard blocks (mock 7): a find the pack is sure of (a malware finding marked for
  quarantine, after the signed-program rail) that is not an Office document is moved to quarantine
  by the guard itself, kept in the history with "Lấy lại" for 30 days, and told once as "Genra AV đã
  chặn mã độc: <file> từ <place>". Office documents are still only reported, so "Dọn sạch giúp tôi"
  keeps their data; untrusted list matches and signed programs still wait for the user.

### Fixed
- The window redraws when the machine overview arrives on any page, not only on "Máy của bạn".

## [0.3.1] - 2026-11-30

The v0.3.0 tag never became a release: its Windows and Linux builds failed. 0.3.1 is 0.3.0 with
that fix.

### Added
- Threat screen shows the computed repair plan before the press (`plan_repair`): the same planner
  "Dọn sạch giúp tôi" runs, read-only, listing every file it cleans, process it stops and startup
  entry it switches off (six rows, then "và N bước khác"), and whether Excel must close first. A
  plan under two minutes old for an unchanged file is the one the press runs.
- "Soạn lời nhắn" (mock 5) on the done and quarantined screens: a ready, editable message for whoever
  sent the file (file name, the threat in plain words, a link to Genra AV's releases), copied with one
  press for Zalo or email. Nothing is sent by Genra.
- Explorer right-click "Kiểm tra bằng Genra AV" (Windows, J1): a per-user verb under
  `HKCU\Software\Classes\*\shell\GenraAV`, written by the app at start (label in the window's
  language) and removed by the NSIS uninstaller or the new switch in Cài đặt (on by default).
- One running Genra (`tauri-plugin-single-instance`): a second launch with a file hands it to the open
  window, which comes to the front and checks it.
- Folder guard ("Canh gác", J1/J8): while the app runs, Downloads and Zalo Received Files are watched
  with OS file notifications (`notify`), each new or changed file that can carry code is scanned once
  quiet for 2 s (partial downloads and Office lock files skipped; Defender not asked, it watches new
  files itself), and a USB stick is scanned when plugged in. A find gives one desktop notification per
  file content, a history entry, and a row in "Tệp tìm thấy"; nothing is moved without the user.
  Switch in Cài đặt (on by default); live status in the sidebar and on "Máy của bạn".
- Tray icon (open, quit; relabelled with the window's language). With the guard on, closing the window
  hides it and Genra keeps guarding from the tray (one notification per session says so); with it
  off, closing quits as before. On macOS the Dock icon brings the window back.
- "Mở cùng máy" (`tauri-plugin-autostart`, on by default, release builds only): a login item starts Genra
  with `--hidden`, window not shown, guard running. The main window now starts hidden and is shown
  in setup unless started that way.

### Changed
- Dependencies brought up to date: cfb 0.16, getrandom 0.4, windows-sys 0.61, sha2 0.11 and
  ed25519-dalek 3 (rule pack signatures unchanged), with the latest patch releases elsewhere; vite 8.4;
  backend on TypeScript 7 and the current wrangler.

### Fixed
- Windows and Linux builds: the macOS-only autostart launcher setting is applied on macOS only (#41).

## [0.2.0] - 2026-11-27

### Added
- Windows install guide with illustrated steps for the Edge and SmartScreen warnings and the
  installer, in Vietnamese and English (`docs/install/`, pictures drawn by `docs/install/generate.py`);
  linked from the README and every release's notes. The NSIS installer shows Vietnamese (English on an
  English Windows).
- Windows Defender as a second opinion (ADR 0004, step 4, #29): a suspicious program, script,
  shortcut, disk image or archive is shown to Defender (`MpCmdRun -DisableRemediation`) when Defender
  is the computer's antivirus; a malware-category detection raises the verdict, with Defender's name.
  Never Office documents or PDFs; a signed program still asks; at most 20 files and two minutes per
  scan. `genra-av scan --defender`, and a `defender` input on the detection report.
- YARA rules for malware families (ADR 0004, step 3, #28): about 3 100 rules from licensed sets
  (YARA Forge core, ReversingLabs), engine boreal, rebuilt byte for byte at signing; every match is
  suspicious unless the pack names the rule as malware.
- Machine disinfection (ADR 0004, 2b, #27): "Dọn sạch giúp tôi" stops the running threat, switches off
  the Run entries, Startup items and scheduled tasks that start it, and lifts the Task Manager,
  Registry Editor and Folder Options locks; every step is undoable.
- USB worm clean-up (ADR 0004, 4b): when a threat is on a removable drive, "Dọn sạch giúp tôi" also
  quarantines the worm's other shortcuts at the root and its files in hidden folders, and shows the
  user's hidden folders and files again (Windows Hidden/System attributes, journal change
  `SetAttributes`, undone with the rest of the repair). Nothing is deleted or renamed; system items
  (System Volume Information, the recycle bin, …) stay hidden; without a worm shortcut nothing is
  unhidden.
- A threat that is not an Office document (shortcut, script, archive, program) is quarantined by
  "Dọn sạch giúp tôi" instead of being sent to the Office cleaner, and the threat screen says so.
- CI on pull requests: engine, machine layer and CLI tests and clippy on Windows and macOS.
- Delivery checks (ADR 0004, step 2), all "suspicious" until measured:
  - inside plain `.zip` archives, every entry is scanned the same way (two levels deep, zip-bomb
    budget), reported as `<rule>@zip` with the entry's name; a password-protected zip holding a
    program is `builtin.zip_locked_program`;
  - scripts (`.js .vbs .hta .ps1 .bat` …) that download and run, or hide code and run it;
  - `.lnk` shortcuts parsed per [MS-SHLLINK] that start PowerShell, cmd, mshta and the like with a
    web address, hidden or encoded commands; `.url` shortcuts that open a program on another machine;
  - disguised names: document extension before a program extension, right-to-left characters.
- `scan_named` (core): the scan with the file's name; the app, the CLI, quick scans and startup
  items use it. `ENGINE` is part of the scan cache fingerprint, so new checks re-read cached files.
- Graded hash reputation (ADR 0004, step 1b): MalwareBazaar hashes of listed commodity families
  (`rules/families.json`), confirmed by at least two other analysis engines and listed for 48 hours,
  go to a trusted list that quarantines without asking; the signing job re-checks every addition
  with MalwareBazaar before it signs, and the trusted list can only grow (removals through the
  allow list). Remote-support tools that MalwareBazaar also lists are never trusted.
- Safety rail: a program with a valid Windows digital signature is never quarantined on a hash
  match alone; it is shown as suspicious and the user decides.
- Weekly detection report (MalwareBazaar samples per file type, clean-corpus false positives).
- Detection: Excel 4.0 (XLM) macro sheets in .xls (also embedded in Word files) and .xlsx/.xlsm, and
  Auto_Open-style names when a macro sheet or VBA is there to run (`builtin.xlm_macro`,
  `builtin.xlm_autorun`); documents that fetch a template, frame or linked OLE object from the web, an
  MHTML address or a network share when opened (`builtin.remote_template`, relationship parts in UTF-8
  or UTF-16). Local paths (`C:\…`, `file:///C:/…`, `file://localhost/…`) are not flagged. All are
  "suspicious". An encrypted .xls cannot be checked for XLM and is noted for information only.
- Scans walk hidden folders and the recycle bin folders on removable drives, where USB worms hide
  their copies.

### Fixed
- A plain password-protected zip no longer reads as "macros cannot be read".
- Decompression is charged to the read budget even when a zip member fails part way, so a package of
  oversized members cannot keep the scanner busy; relationship parts and Workbook streams are read on
  their own small budgets and can no longer make a real VBA project look unreadable.
- Scan progress bar, scaled by the last finished scan of the same kind (a moving bar otherwise).
- Roadmap (`docs/roadmap.md`) and code signing policy (`docs/signing.md`).
- Update dialog "Genra AV Updater": headline, summary and "Có gì mới" in the user's language;
  "Để sau" asks again next launch, × stays quiet until a newer version (Settings still offers it).
- User-facing notes per version and language in `whats-new/` (rules in `docs/whats-new.md`,
  checked by `scripts/whats-new.py`); the release fails without vi and en. The updater's notes are
  now these, not the technical changelog.

### Changed
- The window draws at once; each part (status, history, rules, settings) shows its own loading
  state instead of the whole page waiting.
- Buttons that start a call (undo, check again, add folders, the hash setting) show their own spinner.
- "Máy của bạn" reads health and startup items side by side, starts loading in the background after
  launch, and says what it is checking while it loads instead of showing empty cards.

## [0.1.2] - 2026-11-26

Pre-release: Windows installers are not code-signed yet; macOS is signed and notarised.

### Added
- "Quét tuỳ chọn": scan the whole computer (every drive and USB stick, leaving out Windows and
  installed programs but not Office's startup folder) or several folders picked at once, each
  removable from the list before the scan starts.
- A "Dừng" button on every scan. A stopped scan says so and is never reported as "Máy an toàn".
- The quick scan also walks Pictures, Videos and, on Windows, the OneDrive copies of the usual folders.

### Changed
- A folder scan or a stopped scan keeps what earlier scans found in "Tệp tìm thấy".
- App updates reach official releases only; pre-releases are installed by hand.

## [0.1.1] - 2026-11-26

Pre-release: Windows installers are not code-signed yet; macOS is signed and notarised.

### Added
- Quick scan lists every file it found ("Tệp tìm thấy"), each one press from its own result.
  The list is kept with the scan in history, so after a restart each file can be checked again
  on its own ("Kiểm tra lại") without scanning the whole computer.

### Fixed
- Release: the macOS dmg, already signed by Tauri, is re-signed with `--force` before notarising.

## [0.1.0] - 2026-11-26

First pre-release: Windows installers are not code-signed yet; macOS is signed and notarised.

### Added
- App updates: the app checks the signed GitHub release feed and offers a one-press update.
- Windows smoke test checklist (`docs/testing/windows-smoke.md`) run before a pre-release is promoted.
- Engine: OLE2/OOXML reader, MS-OVBA decompression, VBA module extraction.
- Signed rule packs (Ed25519) with an allow list and rule kill switch. Signed packs must carry
  `expires` (refused once past it), and the highest accepted version is kept in the data folder so
  an older pack, or another pack with the same version, is refused.
- Built-in macro heuristics; rules for the Kangatang Excel worm and generic macro downloaders.
- CLI: `genra-av scan`, `genra-av clean`, `genra-av rules keygen|sign|verify`.
- Quick scan of the places threats arrive (Downloads, Desktop, Documents, Zalo received files, Excel
  startup folders, removable drives), with a verdict cache: second run reads only changed files.
  The cache is tied to the rules and hash lists it was checked with; new lists are applied from the
  stored SHA-256 without reading files again. Every file in XLSTART is read, whatever its extension.
- Hash reputation: sorted binary hash lists shipped beside the signed pack, covered by its signature.
  A match on a public feed is `suspicious` and never quarantines on its own; only a list marked
  `trusted` can. A missing or damaged list warns and the scan goes on with rules only.
- Quarantine: encoded storage under a random id, refuses a file changed since the scan or a link,
  rolls back if the original cannot be removed; restore never overwrites or writes through a link;
  30-day expiry.
- CLI: `genra-av quick-scan [--quarantine]`, `genra-av quarantine list|restore|purge`, `genra-av hashes build`.
- CI rule pack (`.github/workflows/rule-pack.yml`): MalwareBazaar hashes merged every 6 hours, built in
  a read-only job, signed with openssl in the protected `rule-pack` environment; versioned hash lists,
  14-day expiry, refuses to shrink the list. CLI: `rules verify --any-expiry`, `hashes dump`.
- Engine: `clean` writes a macro-free copy of an Office file (OOXML → .xlsx/.docx/.pptx; .xls and .doc
  without their VBA storage; .xls also without OBJPROJ and "Visual Basic module" sheets). VBA parts
  are found by relationship type, content type and content, not by name; remote templates are removed;
  Excel 4.0 macro sheets, auto-run names, macro add-ins and encrypted workbooks are refused.
- Engine: zip input is bounded (256 MB decompressed, 20,000 entries, no duplicate or overlapping
  entries); anything unreadable is reported as `vba_unreadable`, never as clean.
- Backend at `genra-api.craftthecode.dev`: false-positive / bug reports and VBA-only sample upload.
- Desktop app shell (Tauri 2, `app/`): sidebar with six screens, light/dark/system theme, Vietnamese and
  English; "Kiểm tra tệp" scans a dropped or chosen file with the bundled rules; "báo nhầm" sends a
  false-positive report (hash, rule id, note; never the file). Other screens show "Sắp có" states.
- Desktop app v2: navy sidebar with four places (Tổng quan, Kiểm tra tệp, Máy của bạn, Cài đặt), the
  brand band with one action, "Lịch sử & hoàn tác". Signed rule packs are downloaded on start and every
  6 hours, verified (signature, expiry, version floor, hash-list digests) and swapped in atomically;
  the bundled pack is the fallback. "Dọn sạch giúp tôi" replaces the file with a macro-free copy in
  place, keeps the original in quarantine, re-scans, and undoes in one press. "Quét nhanh máy" runs in
  the background with progress and says when it is waiting for the macOS permission prompt.
  Commands that take a path accept only paths picked, dropped or found by a scan in this session.
- Release workflow (`.github/workflows/release.yml`): a `v<x.y.z>` tag builds the Windows (.exe, .msi),
  universal macOS (.dmg) and Linux (.AppImage, .deb) installers, checks the tag against every version
  in the repo, and publishes a GitHub Release with fixed file names, `SHA256SUMS`, build attestations,
  notes from this file and the updater's `latest.json`. macOS signed and notarised; Windows unsigned
  for the beta. `scripts/bump-version.py` sets the version everywhere (docs/releasing.md).
- `genra_av_core::paths::data_dir()` shared by the CLI and the app (`GENRA_AV_DATA_DIR` overrides it).
- Brand, UX decisions, design tokens and v1 mock-ups (`docs/`).
- Machine repair (`crates/machine`): "Dọn sạch giúp tôi" cleans the machine, not just the file. A
  journal written before every change, one-press undo per repair (refused if a file changed since,
  never overwrites), 30-day expiry. Fixed actions only: replace a file with its verified clean copy
  (original quarantined), quarantine a file, remove a worm from Excel's startup folder, reset Office's
  "enable all macros" (Windows, current user), switch off a user startup item. The plan for a Kangatang
  hit (or a rule with `machine_persistence: xlstart`) also covers XLSTART and other infected workbooks.
  Excel status and a polite close request; health (Defender/Gatekeeper, updates, firewall, Office
  macros); startup items with signatures and verdicts. CLI: `genra-av machine health|startup|plan|
  repair|journal|undo`.
- Desktop app on the machine engine: "Dọn sạch giúp tôi" runs the machine plan (the file, Excel's
  startup folder, other infected workbooks in the quick-scan places) with step progress; one "Hoàn tác"
  undoes the whole journal group. When Excel holds what must change, the app shows "Cần đóng Excel
  trước khi dọn", asks Excel to close on "Đóng Excel giúp tôi", checks every second and carries on by
  itself once Excel is gone. "Máy của bạn" shows real health and startup items ("Sửa giúp tôi" for the
  Office macro setting, "Tắt" for this user's suspicious startup items, both undoable) and the places
  the quick scan covers; read once per session on a background thread. Cài đặt shows the install id
  used in reports, with a copy button. The app's own file-level repair is gone.
- Rules carry an optional `message_en` (old packs still load); every rule in `rules/base.json` has one
  and the built-in heuristics have English text. The app shows it when the window is in English.
- A detected file that sits in Excel's startup folder is moved out of it, not cleaned in place.

### Fixed
- macOS: internal volumes such as Recovery are no longer listed as removable drives.
