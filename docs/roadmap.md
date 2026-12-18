# Roadmap

Where Genra AV stands and what comes next. Dates are when a version shipped; plans have no dates.
Goal (strategy.md): catch 80–90 % of what the big suites catch for the threats Vietnamese offices and
families actually receive, while staying light and asking the user as little as possible.

## Shipped (pre-releases)

| Version | What it brought |
|---|---|
| 0.1.0 | Engine (OLE2/OOXML, VBA extraction, signed rule packs, hash lists), "Dọn sạch giúp tôi" with undo (file + XLSTART + Office macro setting), quick scan with cache, quarantine, "Máy của bạn" (health, startup items), app updates, installers for Windows/macOS/Linux |
| 0.1.1 | "Tệp tìm thấy": every file a scan found, one press from its result, kept across restarts |
| 0.1.2 | "Quét tuỳ chọn" (whole computer, or several folders), Stop on every scan, Pictures/Videos/OneDrive in the quick scan |
| 0.2.0 (27/11) | ADR 0004 steps 1b–4: graded hash reputation, archives/scripts/shortcuts, USB worm clean-up, machine disinfection, YARA rules, Defender second opinion; Windows install guide |
| 0.3.1 (30/11; 0.3.0 tag never published) | Repair plan before the press, "Soạn lời nhắn", Explorer right-click, "Canh gác" (Downloads, Zalo, USB), tray and "Mở cùng máy" |
| 0.4.0 (01/12) | "Tổng quan" numbers and health card, red dot on "Máy của bạn" (mocks 1–2); the guard quarantines sure, non-Office malware itself (mock 7) |

## 1.0: first official release

The bar for "official": a Windows user can download, install without a scary warning, and clean the
Kangatang worm with no help (usability-audit.md: 5/5 testers, under 60 s, no questions).

- [x] Windows smoke test on a real PC (Hoan, 26/11).
- [x] Loading shown per component, never a blank card or a page-wide wait; one shared busy pattern
      for buttons (`withPending`).
- [x] Scan progress bar, scaled by the last run of the same kind.
- [x] "Máy của bạn" reads health and startup items side by side and starts in the background.
- [ ] **Windows installers signed** through SignPath Foundation (docs/signing.md). Waiting on approval.
- [ ] Landing page download buttons on (`GENRA_RELEASED = true`) once 1.0 is out.
- [ ] Legal pages reviewed by a lawyer (`GENRA_LEGAL_DRAFT` stays true until then).

## Detection and disinfection (ADR 0004, accepted 27/11)

Catch and clean the common malware people get, not only Office macros, while staying light.

- [x] Excel 4.0 macros, remote templates, hidden folders on USB sticks (PR #20).
- [x] 1a. Measurement harness: weekly report, first run 27/11: 570 recent samples, 43 % caught
      (13 % without hash lists), 3 % rated malware; 0 false positives on 21 713 clean files.
- [x] 1b. Graded hash reputation: trusted families quarantine, re-checked at signing, signed-file rail
      (#24). URLhaus and ThreatFox payload hashes join the untrusted list (#37); the `rule-pack.yml`
      step that runs them waits on a push over SSH (`ci/abusech-feeds-step`).
- [x] 2. Inside archives; scripts, shortcuts, double extensions (#25); USB worm clean-up that
      unhides the real folders (#26).
- [x] 2b. Disinfection on the machine: stop the running threat, switch off what starts it (Run, Startup folder, scheduled tasks), lift Task Manager / Registry Editor / Folder Options locks. Defender exclusions need admin rights: open, waits for a decision on an elevated helper.
- [x] 3. YARA rules for families (boreal engine; ~3 100 rules from licensed sets, rebuilt and re-checked at signing; all suspicious until the clean corpus clears a rule).
- [x] 4. Windows Defender as a second opinion on suspicious files (programs, scripts, shortcuts, images and archives only; malware categories only raise the verdict; signed programs still ask; `scan --defender` and the report's Defender column measure it).
- [ ] 5. Online lookup by hash prefix (k-anonymity), with the privacy policy change. Built and
      merged switched off (#38, `lookup::AVAILABLE = false`); going live waits on the lawyer-reviewed
      policy text (`docs/legal/online-lookup.md`).

## Shipped in 0.3 (reach and fewer steps)

#31 to #36, merged 28/11 after an independent review. #37 (URLhaus/ThreatFox hashes) and #38 (online
lookup, switched off) stay open for the next version.

- [x] Folder guard: Downloads, Zalo and USB sticks watched while Genra runs, notify only on a find (#35);
      tray, close-to-tray and "Mở cùng máy" (#36). Not yet: the separate `genra-guard` process of
      ADR 0003. Moving sure, non-Office malware aside from the guard: since #45.
- [x] Explorer context menu "Kiểm tra bằng Genra AV", one running Genra (#34). Not yet: the Windows 11
      top-level menu (needs a signed sparse package), macOS Finder.
- [x] "Soạn lời nhắn" (#33); repair plan before the press (#32); dependencies (#31).
- Review follow-ups, fixed on main after 0.4.0: a mounted macOS disk image no longer counts as a USB drive;
  both uninstallers remove the Explorer entry and, on a real uninstall, the login item.

## Later

- Microsoft Store channel (MSIX, re-signed by the Store).
- Detection measurement against a public corpus (strategy.md, "How we measure"), published per release.
- Wider file types: scripts and shortcuts arriving in archives, PDF with JavaScript.
- Own domain (genraav.com) for the landing page and backend.
