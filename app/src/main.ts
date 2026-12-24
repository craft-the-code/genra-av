// Genra AV window. Plain TypeScript: four screens do not need a framework, and the window stays
// small and quick to open on old office PCs (ADR 0003, principle 9). Every file action runs in
// Rust; the window only asks and shows (docs/ux/README.md, mock-ups v2).
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { getVersion } from "@tauri-apps/api/app";
import * as api from "./api";
import type { Failure, QuickResult, RepairDone, RepairNeedsExcel, RepairNotDone, RepairView, ScanResult, Severity, Undo } from "./api";
import { icon, line, mark, trigramPattern, type Tone } from "./icons";
import { reason } from "./errors";
import { morphChildren } from "./morph";
import { asksBeforeRestore, attention, conclude, entryScope, isSure, repairKind, worstFirst, type ScanScope } from "./verdict";
import { t, setLang, getLang, type Lang } from "./i18n";

type Page = "overview" | "scan" | "machine" | "settings";
type Theme = "system" | "light" | "dark";
type ScanState =
  | { status: "idle" }
  | { status: "busy"; name: string; slow: boolean; token: number }
  | { status: "done"; result: ScanResult }
  | { status: "error"; code: string; detail: string }
  /** Several files at once (dropped together, or picked together in File Explorer). */
  | { status: "list" };
/** One file of those being checked; neither `result` nor `error` while it waits its turn. */
type Opened = { path: string; result?: ScanResult; error?: string };
type Act =
  | { s: "idle" }
  | { s: "working"; what: "clean" | "quarantine" }
  | { s: "refused"; f: Failure }
  | { s: "failed"; f: Failure }
  /** Mock 4: nothing changed yet, Excel must close; Genra polls and carries on by itself. */
  | { s: "excel"; v: RepairNeedsExcel; path: string; asked: "none" | "genra" | "self"; continuing: boolean; error: string }
  | { s: "not_done"; v: RepairNotDone }
  | { s: "repaired"; done: RepairDone; undoing: boolean; error: string }
  | { s: "quarantined"; q: api.Quarantined };
type ReportState = { open: boolean; note: string; status: "idle" | "sending" | "done" | "error"; error: string };
/** `restored`: a file just taken back from quarantine, with what can be done about it next. */
type Notice = { tone: Tone; text: string; restored?: string; detail?: string } | null;

const PAGES: { id: Page; icon: string }[] = [
  { id: "overview", icon: "house" },
  { id: "scan", icon: "file-check" },
  { id: "machine", icon: "monitor" },
  { id: "settings", icon: "sliders-horizontal" },
];
/** A read that has not come back after this long is almost always the OS permission prompt. */
const PERMISSION_WAIT_MS = 3000;
const HISTORY_ROWS = 5;
const LIST_ROWS = 10;
/** Files File Explorer hands over one by one belong together when they come this close to each other. */
const TOGETHER_MS = 2000;

const state = {
  page: "overview" as Page,
  theme: "light" as Theme,
  appVersion: "",
  update: null as api.UpdateInfo | null,
  updating: "idle" as "idle" | "busy" | "error",
  /** The update dialog is open (it opens once per launch for a version not closed with ×). */
  updateDialog: false,
  rules: null as api.RulesInfo | null,
  settings: { send_hashes: false, shell_menu: true } as api.Settings,
  shellMenu: null as api.ShellMenu | null,
  /** "Canh gác" as Rust reports it, files it found this session (newest first), the last USB scan. */
  guard: null as api.GuardStatus | null,
  guardHits: [] as ScanResult[],
  guardUsb: null as api.GuardUsb | null,
  autostart: null as api.Autostart | null,
  onlineLookup: null as api.OnlineLookup | null,
  scan: { status: "idle" } as ScanState,
  act: { s: "idle" } as Act,
  /** The files asked for together, and whether they are being checked now. */
  opened: { items: [] as Opened[], running: false, at: 0, all: false },
  /** Files asked for while a repair runs or waits for Excel: checked when the user says so after it. */
  later: [] as string[],
  details: false,
  report: { open: false, note: "", status: "idle", error: "" } as ReportState,
  quick: {
    running: false,
    /** What the running scan walks: the usual places, every drive, or a folder. */
    scope: "quick" as "quick" | "full" | "folder",
    stopping: false,
    folder: "",
    files: 0,
    waiting: false,
    /** Windows Defender is being asked about a suspicious file (`folder` is that file). */
    defender: false,
    result: null as QuickResult | null,
    handled: new Set<string>(),
    error: "",
  },
  history: null as api.HistoryView | null,
  historyAll: false,
  hitsAll: false,
  uncheckedAll: false,
  /** The quarantined malware the user is being asked about before it goes back. */
  restoring: "",
  /** "Quét tuỳ chọn": the whole computer, or the folders picked (removable with ×). */
  custom: { open: false, full: false, folders: [] as string[] },
  machine: null as api.MachineOverview | null,
  machineLoading: false,
  machineError: "",
  /** The health fix or startup item being changed right now. */
  machineBusy: "",
  machineNotice: null as { tone: Tone; text: string; undo?: Undo; detail?: string } | null,
  startupAll: false,
  repairProgress: null as api.RepairProgress | null,
  /** Mock 5, "Soạn lời nhắn": a ready message for whoever sent the file, editable, then copied. */
  compose: { open: false, text: "", copied: false },
  /** The repair plan for the threat on screen, computed while the user reads (Rust plan_repair). */
  plan: null as { path: string; status: "loading" | "ready" | "error"; preview: api.PlanPreview | null } | null,
  /** Files the user said are fine, by content (kept on this computer). */
  trusted: [] as api.Trusted[],
  installId: "",
  copied: false,
  notice: null as Notice,
  dragOver: false,
  /** The first-start card is still to be read. */
  welcome: false,
  /** Buttons whose call is in flight (key per button), shown busy one by one, never the page. */
  pending: new Set<string>(),
  /** Startup reads that have not answered yet; each component waits only for its own. */
  loaded: { history: false, rules: false, settings: false },
};
let scanToken = 0;
let openRun = 0;

// ---------- helpers

/** Shared loading pattern: the button that started a call shows a spinner and is disabled until
 * it answers; the rest of the page stays usable. */
async function withPending<T>(key: string, run: () => Promise<T>): Promise<T> {
  state.pending.add(key);
  render();
  try {
    return await run();
  } finally {
    state.pending.delete(key);
    render();
  }
}

/** Attributes for a button tied to `withPending(key, …)`. */
function busyAttr(key: string): string {
  return state.pending.has(key) ? ' disabled aria-busy="true" data-busy="true"' : "";
}

const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

function store(key: string, value?: string): string | null {
  try {
    if (value !== undefined) localStorage.setItem(key, value);
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

const nf = (n: number) => n.toLocaleString(getLang() === "vi" ? "vi-VN" : "en-US");

function fmtSize(n: number): string {
  const f = (x: number) => x.toLocaleString(getLang(), { maximumFractionDigits: x < 10 ? 1 : 0 });
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${f(n / 1024)} KB`;
  return `${f(n / 1024 / 1024)} MB`;
}

function fmtWhen(secs: number): string {
  const d = new Date(secs * 1000);
  const time = d.toLocaleTimeString(getLang(), { hour: "2-digit", minute: "2-digit" });
  const today = new Date().toDateString() === d.toDateString();
  return today ? time : `${time} ${d.toLocaleDateString(getLang(), { day: "2-digit", month: "2-digit" })}`;
}

const fmtDate = (secs: number) => new Date(secs * 1000).toLocaleDateString(getLang(), { day: "2-digit", month: "2-digit", year: "numeric" });

function relTime(secs: number): string {
  const diff = Math.max(0, Date.now() / 1000 - secs);
  if (diff < 60) return t("time.just_now");
  if (diff < 3600) return t("time.minutes", { n: Math.floor(diff / 60) });
  if (diff < 6 * 3600) return t("time.hours", { n: Math.floor(diff / 3600) });
  return t("time.at", { time: fmtWhen(secs) });
}

/** Shortens a folder for display: the home folder becomes ~, long paths keep their last parts. */
function shortFolder(p: string): string {
  const parts = p.split(/[\\/]/).filter(Boolean);
  const users = parts.findIndex((x) => x === "Users" || x === "home");
  const rest = users >= 0 && parts.length > users + 2 ? ["~", ...parts.slice(users + 2)] : parts;
  return rest.length > 4 ? `…/${rest.slice(-3).join("/")}` : rest.join("/") || p;
}

const baseName = (p: string) => p.split(/[\\/]/).pop() ?? p;

/** The English text when the window is in English and it exists, else the Vietnamese one. */
const tr = (vi: string, en?: string | null) => (getLang() === "en" && en ? en : vi);

const tone = (r: ScanResult): Tone => {
  const v = r.report.verdict;
  if (isSure(r)) return "bad";
  if (v === "malware" || v === "suspicious") return "warn";
  return "ok";
};
const isThreat = (r: ScanResult) => r.report.verdict === "malware" || r.report.verdict === "suspicious";
const verdictTone = (v?: Severity | null): Tone => (v === "malware" ? "bad" : v === "suspicious" ? "warn" : "ok");

function statusWord(r: ScanResult): string {
  if (r.hash_only) return t("status.hash");
  const tn = tone(r);
  return tn === "bad" ? t("status.malware") : tn === "warn" ? t("status.suspicious") : t("status.safe");
}

function familyName(family: string): string {
  const key = `family.${family}`;
  const s = t(key);
  return s === key ? family : s;
}

/** The finding that decides the verdict (highest severity, first in pack order). */
function topFinding(r: ScanResult) {
  const rank: Record<Severity, number> = { info: 0, suspicious: 1, malware: 2 };
  return [...r.report.findings].sort((a, b) => rank[b.severity] - rank[a.severity])[0] ?? null;
}

function failureCode(e: unknown): Failure {
  if (e && typeof e === "object" && "code" in e) return e as Failure;
  return { kind: "failed", code: "other", detail: String(e) };
}

/** Why something failed, as a sentence; the system's own words go under `tech`. */
const why = (detail: string) => t(`why.${reason(detail)}`);
const tech = (detail?: string) =>
  detail ? `<details class="tech"><summary data-fid="tech">${esc(t("why.tech"))}</summary><code class="mono">${esc(detail)}</code></details>` : "";

// ---------- theme

function applyTheme() {
  const root = document.documentElement;
  if (state.theme === "system") root.removeAttribute("data-theme");
  else root.setAttribute("data-theme", state.theme);
}

// ---------- sidebar

function rulesLine(): string {
  const r = state.rules;
  if (!r) return state.loaded.rules ? "" : t("footer.rules.loading");
  if (r.source === "installed" && r.last_ok) return t("footer.rules.updated", { when: relTime(r.last_ok) });
  if (r.source === "bundled" && r.last_error) return t("footer.rules.bundled_failed");
  return t("footer.rules.bundled");
}

/** Mock 1: a red dot on "Máy của bạn" while a health fix or an unknown-and-bad startup item waits. */
function machineNeedsYou(): boolean {
  const m = state.machine;
  return !!m && (attention(m.health).length > 0 || m.startup.some((s) => s.verdict === "bad"));
}

function sidebar(): string {
  const items = PAGES.map(
    ({ id, icon: ic }) =>
      `<li><button class="nav-item" data-action="nav" data-page="${id}" data-fid="nav-${id}"${
        state.page === id ? ' aria-current="page"' : ""
      }>${line(ic)}<span>${esc(t(`nav.${id}`))}</span>${id === "machine" && machineNeedsYou() ? `<span class="nav-dot" aria-hidden="true"></span><span class="sr-only">${esc(t("nav.machine.todo"))}</span>` : ""}</button></li>`,
  ).join("");
  return `<aside class="side">
    <div class="brand">${mark}<span class="brand-name">GENRA <span>AV</span></span></div>
    <nav aria-label="${esc(t("nav.label"))}"><ul class="nav">${items}</ul></nav>
    <div class="side-foot">
      <div class="line">${line("shield", 16)}<span>${esc(guardFooter())}</span></div>
      ${state.update ? `<button class="link footer-update" data-action="goto-update" data-fid="goto-update">${esc(t("update.footer", { version: state.update.version }))}</button>` : ""}
      <div class="line rules">${esc(rulesLine())}</div>
    </div>
  </aside>`;
}

// ---------- Tổng quan

/** Files found and not dealt with yet, sure malware first: the folder guard's, then the last scan's. */
function remainingHits(): ScanResult[] {
  const all = [...state.guardHits, ...(state.quick.result?.hits ?? [])];
  const seen = new Set<string>();
  return worstFirst(all.filter((h) => !state.quick.handled.has(h.path) && !seen.has(h.path) && seen.add(h.path)));
}

function guardFooter(): string {
  const g = state.guard;
  if (!g) return t("footer.guard.loading");
  if (!g.on) return t("footer.guard.off");
  if (g.scanning) return t("footer.guard.usb", { drive: g.scanning });
  return t("footer.guard.on");
}

function lastQuickEntry(): api.Entry | undefined {
  return state.history?.entries.find((e) => e.kind === "quick_scan");
}

type Pending = { entry: api.Entry; item: api.HitItem };

/** Files earlier scans found that nothing has dealt with, newest scan first. A folder scan or a
 * stopped scan saw only part of the computer, so the scans before it still count; a quick or
 * whole-computer scan that ran to the end replaces everything older. */
function pendingItems(): Pending[] {
  const out: Pending[] = [];
  const seen = new Set<string>();
  for (const e of state.history?.entries ?? []) {
    if (e.kind !== "quick_scan") continue;
    for (const item of openItems(e)) {
      if (!seen.has(item.path)) {
        seen.add(item.path);
        out.push({ entry: e, item });
      }
    }
    if (entryScope(e) !== "folder" && !e.stopped) break;
  }
  return out;
}

/** What the last scan covered and when. */
function scannedText(e: api.Entry): string {
  const scope = entryScope(e);
  const folders = e.folders ?? 1;
  const args = { when: t("time.at", { time: fmtWhen(e.at) }), files: nf(e.files ?? 0), folder: shortFolder(e.path ?? ""), n: folders };
  const key =
    scope === "full" ? "band.safe.full" : scope === "folder" ? (folders > 1 ? "band.safe.folders" : "band.safe.folder") : "band.safe.text";
  return t(key, args);
}

/** Files the last finished scan of this kind looked at: the scale for the progress bar. Folder
 * scans differ each time, so they get no scale. */
function expectedFiles(scope: ScanScope): number {
  if (scope === "folder") return 0;
  const prev = (state.history?.entries ?? []).find((e) => e.kind === "quick_scan" && entryScope(e) === scope && !e.stopped);
  return prev?.files ?? 0;
}

/** Percent against the last run (held at 99 % until done); a moving bar when there is no scale. */
function progressBar(scope: ScanScope, files: number): string {
  const total = expectedFiles(scope);
  if (!total) {
    return `<div class="progress indeterminate" role="progressbar" aria-label="${esc(t("band.progress"))}"><span></span></div>`;
  }
  const pct = Math.min(99, Math.floor((files * 100) / total));
  return `<div class="progress-line"><div class="progress" role="progressbar" aria-label="${esc(t("band.progress"))}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}"><span style="width:${pct}%"></span></div><span class="progress-pct">${pct}%</span></div>`;
}

function band(): string {
  const q = state.quick;
  let tn: Tone | "busy" | "mark" = "mark";
  let title = "";
  let text: string[] = [];
  let action = "";
  const primary = (a: string, label: string) =>
    `<button class="btn on-dark primary" data-action="${a}" data-fid="band-${a}">${esc(label)}</button>`;
  const secondary = (a: string, label: string) =>
    `<button class="btn on-dark" data-action="${a}" data-fid="band-${a}">${line("refresh-cw", 16)}${esc(label)}</button>`;
  const hits = remainingHits();
  let ok = false;
  let progress = "";

  if (q.running) {
    tn = q.waiting ? "mark" : "busy";
    if (q.waiting) {
      title = t("band.waiting.title");
      text = [t("band.waiting.text", { folder: shortFolder(q.folder) })];
    } else {
      title = t(q.scope === "full" ? "band.running.full" : q.scope === "folder" ? "band.running.folder" : "band.running.title");
      text = [
        q.defender
          ? t("band.defender.text", { name: baseName(q.folder) })
          : q.folder
            ? t("band.running.text", { folder: shortFolder(q.folder), files: nf(q.files) })
            : t("band.running.start"),
      ];
    }
    if (!q.waiting) progress = progressBar(q.scope, q.files);
    action = q.stopping
      ? `<button class="btn on-dark" disabled>${esc(t("band.stopping"))}</button>`
      : `<button class="btn on-dark" data-action="stop-scan" data-fid="band-stop">${esc(t("band.stop"))}</button>`;
  } else if (!state.loaded.history) {
    // Only the band waits for the history read; the rest of the page is already there.
    tn = "busy";
    title = t("band.loading");
  } else if (hits.length) {
    const first = hits[0];
    const sure = isSure(first);
    tn = sure ? "bad" : "warn";
    title = t(sure ? "band.hits.title" : "band.look.title", { n: hits.length });
    const what = first.hash_only ? t("status.hash").toLowerCase() : familyName(topFinding(first)?.family ?? "");
    text = [
      hits.length > 1 ? t("band.hits.more", { name: first.name, what, more: hits.length - 1 }) : t("band.hits.one", { name: first.name, what }),
      t(sure ? "band.hits.promise" : "band.look.text"),
    ];
    action = sure ? primary("band-clean", t("band.clean")) : primary("band-look", t("band.look"));
  } else {
    const last = lastQuickEntry();
    const pending = pendingItems().length;
    if (pending) {
      tn = "warn";
      title = t("band.previous.title", { n: pending });
      text = [t("band.previous.listed")];
      action = primary("quick", t("band.scan"));
    } else if (last && (last.hits ?? 0) > 0 && !(last.items ?? []).length) {
      // Written before scans kept their file list.
      tn = "warn";
      title = t("band.previous.title", { n: last.hits ?? 0 });
      text = [t("band.previous.text")];
      action = primary("quick", t("band.scan"));
    } else {
      const health = state.machine?.health ?? null;
      const said = conclude(last, health);
      ok = said === "safe" || said === "scan_clear" || said === "folder_clear";
      tn = ok ? "ok" : said === "health" ? "warn" : said === "unchecked" ? "soon" : "mark";
      action = ok || said === "unchecked" ? secondary("quick", t("band.scan")) : primary("quick", t("band.scan"));
      if (said === "health") {
        const bad = (health ?? []).filter((h) => h.status === "bad");
        title = t("band.health.title", { n: bad.length });
        text = [...bad.map((h) => `${tr(h.title_vi, h.title_en)}: ${tr(h.detail_vi, h.detail_en)}`), ...(last ? [scannedText(last)] : [])];
        action = `<button class="btn on-dark primary" data-action="nav" data-page="machine" data-fid="band-machine">${esc(t("health.summary.more"))}</button>`;
      } else if (said === "unchecked") {
        title = t("band.unchecked.title");
        text = [t("band.unchecked.text", { n: nf(last?.unchecked ?? 0), files: nf(last?.files ?? 0), when: t("time.at", { time: fmtWhen(last?.at ?? 0) }) })];
      } else {
        title = t(`band.${said}.title`);
        text = [ok && last ? scannedText(last) : t(`band.${said}.text`, { files: nf(last?.files ?? 0) })];
      }
    }
  }
  if (q.error) text.push(t("band.error", { detail: why(q.error) }));
  // The usual scan stays the one button; the wider ones sit beside it as quiet links.
  const more =
    q.running || state.custom.open || !state.loaded.history
      ? ""
      : `<div class="band-more"><button class="link on-dark" data-action="custom-open" data-fid="band-custom">${esc(t("band.custom"))}</button></div>`;
  const glyph =
    tn === "busy"
      ? '<div class="band-spinner" aria-hidden="true"></div>'
      : tn === "mark"
        ? `<div class="band-mark">${q.waiting ? line("lock", 30) : mark}</div>`
        : icon(tn);
  return `<section class="band${ok ? " ok" : ""}" aria-labelledby="band-title">
    ${trigramPattern}
    <div class="band-icon">${glyph}</div>
    <div class="band-body">
      <h2 id="band-title">${esc(title)}</h2>
      ${text.map((x) => `<p>${esc(x)}</p>`).join("")}
      ${progress}
      ${action ? `<div class="actions">${action}</div>` : ""}
      ${more}
    </div>
  </section>`;
}

const HIT_ROWS = 5;

/** Files a quick scan found that an earlier repair or quarantine has not dealt with yet. */
function openItems(e: api.Entry): api.HitItem[] {
  const dealt = new Set(
    (state.history?.entries ?? [])
      // Repaired, moved aside, or checked again since and found clean.
      .filter((x) => x.at >= e.at && (((x.kind === "repair" || x.kind === "quarantine") && !x.undone) || (x.kind === "check" && !x.verdict && !x.unchecked)))
      .flatMap((x) => [x.path as string, ...(x.sources ?? [])]),
  );
  return (e.items ?? []).filter((i) => !i.settled && !dealt.has(i.path) && !state.quick.handled.has(i.path));
}

/** "Quét tuỳ chọn": the whole computer, or folders the user picks (several at once). */
function customCard(): string {
  const c = state.custom;
  if (!c.open || state.quick.running) return "";
  const rows = c.folders
    .map(
      (f, i) => `<li class="row">${line("folder", 18)}<div class="row-text"><div class="row-name">${esc(baseName(f) || f)}</div><div class="row-sub">${esc(shortFolder(f))}</div></div>
        <button class="icon-btn" data-action="custom-remove" data-path="${esc(f)}" data-fid="custom-x-${i}" aria-label="${esc(t("custom.remove", { folder: baseName(f) || f }))}">${line("x", 16)}</button></li>`,
    )
    .join("");
  const ready = c.full || c.folders.length > 0;
  return `<section class="card custom" aria-labelledby="custom-title">
    <h2 class="overline" id="custom-title">${esc(t("custom.title"))}</h2>
    <label class="check">
      <input type="checkbox" name="custom_full" ${c.full ? "checked" : ""} data-fid="custom-full">
      <span><strong>${esc(t("custom.full"))}</strong><span class="row-sub">${esc(t("custom.full.hint"))}</span></span>
    </label>
    ${
      c.full
        ? ""
        : `${rows ? `<ul class="rows">${rows}</ul>` : `<p class="empty">${esc(t("custom.empty"))}</p>`}
      <button class="link with-icon" data-action="custom-add" data-fid="custom-add"${busyAttr("pick-folders")}>${line("plus", 16)}${esc(t("custom.add"))}</button>`
    }
    <div class="actions">
      <button class="btn primary" data-action="custom-start" data-fid="custom-start" ${ready ? "" : "disabled"}>${esc(t("custom.start"))}</button>
      <button class="btn" data-action="custom-close" data-fid="custom-close">${esc(t("custom.close"))}</button>
    </div>
  </section>`;
}

/** "Tệp tìm thấy": every file the quick scan found, each one press from its own result. */
function hitsCard(): string {
  if (state.quick.running) return "";
  type HitRow = { tone: Tone; name: string; sub: string; action: string };
  const folder = (p: string) => shortFolder(p.slice(0, Math.max(0, p.length - baseName(p).length)));
  let rows: HitRow[] = [];
  const current = remainingHits();
  if (current.length) {
    rows = current.map((r, i) => ({
      tone: tone(r),
      name: r.name,
      sub: [r.hash_only ? t("status.hash") : familyName(topFinding(r)?.family ?? ""), folder(r.path)].filter(Boolean).join(" · "),
      action: `<button class="link" data-action="hit-open" data-path="${esc(r.path)}" data-fid="hit-${i}">${esc(t("hits.open"))}<span class="sr-only"> ${esc(r.name)}</span></button>`,
    }));
  }
  // Files earlier scans found (a folder scan does not clear what the quick scan saw elsewhere).
  const listed = new Set(current.map((r) => r.path));
  const older = pendingItems().filter((p) => !listed.has(p.item.path));
  rows = rows.concat(
    older.map(({ entry, item: it }, i) => ({
      tone: it.hash_only ? "warn" : verdictTone(it.verdict),
      name: it.name,
      sub: [it.hash_only ? t("status.hash") : it.family ? familyName(it.family) : "", folder(it.path)].filter(Boolean).join(" · "),
      action: `<button class="link" data-action="hit-recheck" data-entry="${esc(entry.id)}" data-path="${esc(it.path)}" data-fid="hit-old-${i}"${busyAttr(`recheck:${it.path}`)}>${esc(t("hits.recheck"))}<span class="sr-only"> ${esc(it.name)}</span></button>`,
    })),
  );
  if (!rows.length) return "";
  const shown = state.hitsAll ? rows : rows.slice(0, HIT_ROWS);
  const list = shown
    .map((r) => `<li class="row">${icon(r.tone)}<div class="row-text"><div class="row-name">${esc(r.name)}</div><div class="row-sub">${esc(r.sub)}</div></div>${r.action}</li>`)
    .join("");
  const more =
    rows.length > HIT_ROWS
      ? `<button class="link quiet" data-action="hits-all" data-fid="hits-all">${esc(state.hitsAll ? t("history.less") : t("history.more", { n: rows.length }))}</button>`
      : "";
  return `<section class="card hits" aria-labelledby="hits-title">
    <h2 class="overline" id="hits-title">${esc(t("hits.title", { n: rows.length }))}</h2>
    <ul class="rows">${list}</ul>${more}
  </section>`;
}

/** "Chưa kiểm tra được": what the last scan met and could not check, and why. */
function uncheckedCard(): string {
  const r = state.quick.result;
  if (state.quick.running || !r?.unchecked) return "";
  const rows = r.unchecked_items
    .slice(0, state.uncheckedAll ? undefined : HIT_ROWS)
    .map(
      (u) => `<li class="row">${icon("soon")}<div class="row-text"><div class="row-name" title="${esc(u.path)}">${esc(baseName(u.path) || u.path)}</div><div class="row-sub">${esc(t(`unchecked.${u.why}`))} · ${esc(shortFolder(u.path))}</div></div></li>`,
    )
    .join("");
  const more =
    r.unchecked_items.length > HIT_ROWS
      ? `<button class="link quiet" data-action="unchecked-all" data-fid="unchecked-all">${esc(state.uncheckedAll ? t("history.less") : t("unchecked.more", { n: r.unchecked_items.length }))}</button>`
      : "";
  return `<section class="card hits" aria-labelledby="unchecked-title">
    <h2 class="overline" id="unchecked-title">${esc(t("unchecked.title", { n: nf(r.unchecked) }))}</h2>
    <ul class="rows">${rows}</ul>${more}
  </section>`;
}

type Row = { at: number; tone: Tone; name: string; sub: string; undo?: Undo; undoLabel?: string; undone?: boolean; ask?: boolean };

function historyRows(): Row[] {
  const h = state.history;
  if (!h) return [];
  const rows: Row[] = h.entries.map((e) => {
    const when = fmtWhen(e.at);
    const fam = e.family ? familyName(e.family) : "";
    switch (e.kind) {
      case "repair":
        return {
          at: e.at,
          tone: e.undone ? "soon" : "ok",
          name: e.name,
          sub: [t(e.path ? "history.repaired" : "history.quarantined"), fam, when].filter(Boolean).join(" · "),
          undo: e.can_undo ? e.undo : undefined,
          undoLabel: t("history.undo"),
          undone: e.undone,
        };
      case "unfinished":
        return {
          at: e.at,
          tone: e.undone ? "soon" : "warn",
          name: e.name,
          sub: [t("history.unfinished"), fam, when].filter(Boolean).join(" · "),
          undo: e.can_undo ? e.undo : undefined,
          undoLabel: t("history.undo"),
          undone: e.undone,
        };
      case "fix":
        return {
          at: e.at,
          tone: e.undone ? "soon" : "ok",
          name: fixName(e.family ?? ""),
          sub: [t("history.fixed"), when].join(" · "),
          undo: e.can_undo ? e.undo : undefined,
          undoLabel: t("history.undo"),
          undone: e.undone,
        };
      case "startup_off":
        return {
          at: e.at,
          tone: e.undone ? "soon" : "ok",
          name: e.name,
          sub: [t("history.startup_off"), when].join(" · "),
          undo: e.can_undo ? e.undo : undefined,
          undoLabel: t("history.undo"),
          undone: e.undone,
        };
      case "quarantine":
        return {
          at: e.at,
          tone: e.undone ? "soon" : e.verdict === "malware" ? "bad" : "warn",
          name: e.name,
          sub: [t("history.quarantined"), fam, when].filter(Boolean).join(" · "),
          undo: e.can_undo ? e.undo : undefined,
          undoLabel: t("history.restore"),
          ask: asksBeforeRestore(e.verdict),
          undone: e.undone,
        };
      case "quick_scan": {
        const hits = e.hits ?? 0;
        return {
          at: e.at,
          tone: hits ? verdictTone(e.verdict) : e.stopped ? "warn" : e.unchecked || !e.files ? "soon" : "ok",
          name:
            entryScope(e) === "full"
              ? t("history.full")
              : entryScope(e) === "folder"
                ? (e.folders ?? 1) > 1
                  ? t("history.folders", { n: e.folders ?? 0 })
                  : t("history.folder", { folder: shortFolder(e.path ?? "") })
                : t("history.quick"),
          sub: `${t(hits ? "history.quick.hits" : e.stopped ? "history.quick.stopped" : e.unchecked ? "history.quick.unchecked" : "history.quick.safe", { files: nf(e.files ?? 0), hits, n: nf(e.unchecked ?? 0) })} · ${when}`,
        };
      }
      default:
        return {
          at: e.at,
          tone: !e.verdict && e.unchecked ? "soon" : verdictTone(e.verdict),
          name: e.name,
          sub: [e.verdict ? (e.verdict === "malware" ? t("status.malware") : t("status.suspicious")) : t(e.unchecked ? "status.partial" : "status.safe"), e.unchecked && !e.verdict ? "" : fam, when]
            .filter(Boolean)
            .join(" · "),
        };
    }
  });
  for (const i of h.other_quarantine)
    rows.push({
      at: i.quarantined_at,
      tone: "warn",
      ask: true,
      name: baseName(i.original_path),
      sub: [t("history.quarantined"), i.reason ? familyName(i.reason) : "", fmtWhen(i.quarantined_at)].filter(Boolean).join(" · "),
      undo: { type: "quarantine", id: i.id },
      undoLabel: t("history.restore"),
    });
  return rows.sort((a, b) => b.at - a.at);
}

function fixName(id: string): string {
  const key = `fix.${id}`;
  const s = t(key);
  return s === key ? id : s;
}

function historyCard(): string {
  if (!state.loaded.history) {
    return `<section class="card history" aria-labelledby="history-title" aria-busy="true">
    <h2 class="overline" id="history-title">${esc(t("history.title"))}</h2><ul class="rows">${skeletonRows(2)}</ul></section>`;
  }
  const rows = historyRows();
  const shown = state.historyAll ? rows : rows.slice(0, HISTORY_ROWS);
  const list = shown
    .map((r, i) => {
      if (r.undo && state.restoring === r.undo.id) return `<li class="row">${icon(r.tone)}<div class="row-text"><div class="row-name">${esc(r.name)}</div>${confirmRestore(r.undo.id)}</div></li>`;
      const act = r.undo
        ? `<button class="link with-icon" data-action="${r.ask ? "restore-ask" : "undo"}" data-type="${r.undo.type}" data-id="${esc(r.undo.id)}" data-fid="undo-${i}"${busyAttr(`undo:${r.undo.id}`)}>${line("undo-2", 16)}${esc(r.undoLabel ?? "")}<span class="sr-only"> ${esc(r.name)}</span></button>`
        : r.undone
          ? `<span class="muted caption">${esc(t("history.undone"))}</span>`
          : "";
      return `<li class="row">${icon(r.tone)}<div class="row-text"><div class="row-name">${esc(r.name)}</div><div class="row-sub">${esc(r.sub)}</div></div>${act}</li>`;
    })
    .join("");
  const more =
    rows.length > HISTORY_ROWS
      ? `<button class="link quiet" data-action="history-all" data-fid="history-all">${esc(state.historyAll ? t("history.less") : t("history.more", { n: rows.length }))}</button>`
      : "";
  return `<section class="card history" aria-labelledby="history-title">
    <h2 class="overline" id="history-title">${esc(t("history.title"))}</h2>
    ${list ? `<ul class="rows">${list}</ul>${more}` : `<p class="empty">${esc(t("history.empty"))}</p>`}
  </section>`;
}

/** Asked in place before malware goes back where it was: "Lấy lại" sits among harmless undo buttons. */
function confirmRestore(id: string): string {
  return `<div class="confirm" role="group" aria-label="${esc(t("restore.ask"))}"><p>${esc(t("restore.ask"))}</p>
    <div class="actions"><button class="btn small" data-action="restore-no" data-fid="restore-no">${esc(t("restore.no"))}</button>
      <button class="link" data-action="undo" data-type="quarantine" data-id="${esc(id)}" data-fid="restore-yes"${busyAttr(`undo:${id}`)}>${esc(t("restore.yes"))}</button></div></div>`;
}

function noticeBlock(): string {
  const n = state.notice;
  if (!n) return "";
  const next = n.restored
    ? `<span class="actions"><button class="link" data-action="check-path" data-path="${esc(n.restored)}" data-fid="restored-check">${esc(t("restored.check"))}</button>
      <button class="link" data-action="trust" data-path="${esc(n.restored)}" data-fid="restored-trust"${busyAttr("trust")}>${esc(t("trust.action"))}</button></span>`
    : "";
  return `<div class="notice ${n.tone}" role="status">${icon(n.tone)}<span>${esc(n.text)}${tech(n.detail)}${next}</span></div>`;
}

/** Days a repair or quarantine stays undoable (KEEP_DAYS in the journal and quarantine). */
const KEEP_DAYS = 30;
const DAY = 86_400;

/** Mock 2: three numbers under the band. Files the last full scan of the usual places looked at,
 * what was moved aside in the last 7 days, what was cleaned and can still be undone. */
function statsRow(): string {
  const h = state.history;
  if (!h || state.quick.running) return "";
  const now = Date.now() / 1000;
  const lastScan = h.entries.find((e) => e.kind === "quick_scan" && !e.stopped);
  const week = now - 7 * DAY;
  const blocked =
    h.entries.filter((e) => (e.kind === "quarantine" || (e.kind === "repair" && !e.path)) && !e.undone && e.at >= week).length +
    h.other_quarantine.filter((q) => q.quarantined_at >= week).length;
  const cleaned = h.entries.filter((e) => e.kind === "repair" && !!e.path && !e.undone && e.can_undo && e.at >= now - KEEP_DAYS * DAY);
  if (!lastScan && !blocked && !cleaned.length) return "";
  const oldest = cleaned.length ? Math.min(...cleaned.map((e) => e.at)) : 0;
  const daysLeft = Math.max(1, Math.ceil((oldest + KEEP_DAYS * DAY - now) / DAY));
  const tile = (id: string, label: string, value: string, sub: string) =>
    `<div class="stat" role="group" aria-labelledby="stat-${id}"><div class="stat-label" id="stat-${id}">${esc(label)}</div><div class="stat-value">${esc(value)}</div><div class="stat-sub">${esc(sub)}</div></div>`;
  return `<section class="stats" aria-label="${esc(t("stats.label"))}">
    ${tile("files", t("stats.files"), lastScan ? nf(lastScan.files ?? 0) : "—", lastScan ? t("stats.files.sub", { when: fmtWhen(lastScan.at) }) : t("stats.files.none"))}
    ${tile("blocked", t("stats.blocked"), nf(blocked), t("stats.blocked.sub"))}
    ${tile("cleaned", t("stats.cleaned"), nf(cleaned.length), cleaned.length ? t("stats.cleaned.sub", { days: daysLeft }) : t("stats.cleaned.none"))}
  </section>`;
}

/** Mock 2: the machine's health in one card on "Tổng quan" while nothing else needs the user. */
function healthSummary(): string {
  const m = state.machine;
  if (!m || state.quick.running || remainingHits().length) return "";
  const look = attention(m.health);
  const items = [...look, ...m.health.filter((x) => !look.includes(x) && x.status !== "unknown")].slice(0, 4);
  if (!items.length) return "";
  const rows = items
    .map((x) => `<li class="row compact">${icon(healthTone(x.status))}<div class="row-text"><div class="row-name">${esc(tr(x.title_vi, x.title_en))}</div></div><span></span></li>`)
    .join("");
  const todo = look.length;
  const go = `<button class="link" data-action="nav" data-page="machine" data-fid="health-go">${esc(todo ? t("health.summary.fix", { n: todo }) : t("health.summary.more"))}</button>`;
  return `<section class="card health-summary" aria-labelledby="health-summary-title">
    <h2 class="overline" id="health-summary-title">${esc(t("machine.health"))}</h2>
    <ul class="rows">${rows}</ul>${go}
  </section>`;
}

/** Once, on the first start: what Genra has switched on by itself, and that files stay here. It says
 * only what is really on (a login item may be refused, the guard switched off). */
function welcomeCard(): string {
  if (!state.welcome || !state.guard || !state.autostart) return "";
  const said = [
    state.guard.on ? t("welcome.guard") : "",
    state.autostart.registered ? t("welcome.autostart") : "",
    t("welcome.private"),
  ].filter(Boolean);
  return `<section class="card" aria-labelledby="welcome-title"><h2 class="overline" id="welcome-title">${esc(t("welcome.title"))}</h2>
    <ul class="bullets ok">${said.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
    <div class="actions welcome-actions"><button class="btn" data-action="welcome-ok" data-fid="welcome-ok">${esc(t("welcome.ok"))}</button>
      <button class="link" data-action="nav" data-page="settings" data-fid="welcome-settings">${esc(t("welcome.change"))}</button></div></section>`;
}

function overview(): string {
  return `<h1 tabindex="-1">${esc(t("overview.title"))}</h1>
    ${noticeBlock()}
    ${band()}
    ${welcomeCard()}
    ${statsRow()}
    ${customCard()}
    ${hitsCard()}
    ${uncheckedCard()}
    ${healthSummary()}
    ${historyCard()}
    <p class="hint">${esc(t(state.shellMenu?.supported && state.shellMenu.on && !state.shellMenu.error ? "hint.right_click" : "hint.drop"))}</p>`;
}

// ---------- Kiểm tra tệp

function dropZone(): string {
  return `<section class="drop" aria-labelledby="drop-title">
    <h2 id="drop-title">${esc(t("scan.drop.title"))}</h2>
    <p>${esc(t("scan.drop.hint"))}</p>
    <button class="link" data-action="pick" data-fid="pick">${esc(t("scan.drop.pick"))}</button>
  </section>`;
}

function safeResult(r: ScanResult): string {
  const rep = r.report;
  const notes = r.not_checked.map((n) => tr(n.vi, n.en));
  // On Genra's own safe list the whole file is known, whatever could not be opened.
  const partial = notes.length > 0 && !rep.allowed;
  const checked: string[] = [];
  if (rep.allowed) checked.push(t("result.safe.allowed"));
  if (rep.kind === "other") checked.push(t("result.safe.not_office"));
  // "Safe" must not be said of what could not be looked at (a password, a locked or damaged archive).
  else if (!partial || rep.vba_modules.length) checked.push(rep.vba_modules.length ? t("result.safe.macro_quiet") : t("result.safe.no_macro"));
  checked.push(t(partial ? "result.partial.no_match" : "result.safe.no_match", { version: state.rules?.version ?? "" }));
  return `<section class="card hero result" aria-labelledby="res-title">
    ${icon(partial ? "soon" : "ok")}
    <div class="result-body">
      <div class="result-head">
        <span class="status-word ${partial ? "soon" : "ok"}">${esc(t(partial ? "status.partial" : "status.safe"))}</span>
        <h2 id="res-title">${esc(t(partial ? "result.partial.title" : "result.safe.title"))}</h2>
        <p>${esc(r.name)} · ${fmtSize(r.size)}</p>
      </div>
      ${partial ? `<div class="notice warn" role="note">${icon("warn")}<span>${notes.map(esc).join(" ")} ${esc(t("result.partial.advice"))}</span></div>` : ""}
      <div><h3 class="overline">${esc(t(partial ? "result.partial.checked" : "result.safe.checked"))}</h3>
        <ul class="bullets${partial ? "" : " ok"}">${checked.map((c) => `<li>${esc(c)}</li>`).join("")}</ul></div>
      <div class="actions">
        <button class="btn" data-action="reveal" data-path="${esc(r.path)}" data-fid="reveal">${esc(t("result.reveal"))}</button>
        <button class="link" data-action="pick" data-fid="again">${esc(t("result.again"))}</button>
      </div>
    </div>
  </section>`;
}

function detailsPanel(r: ScanResult): string {
  const rep = r.report;
  const findings = rep.findings
    .map(
      (f) => `<dt>${esc(t("details.rule"))}</dt><dd class="mono">${esc(f.rule)}</dd>
        <dt>${esc(t("details.family"))}</dt><dd>${esc(f.family)} · ${esc(t(`severity.${f.severity}`))}</dd>`,
    )
    .join("");
  const modules = rep.vba_modules.length
    ? rep.vba_modules.map((m) => `${esc(m.name)} (${fmtSize(m.bytes)})`).join(", ")
    : esc(t("details.modules.none"));
  const act = state.act;
  const extra =
    act.s === "refused" || act.s === "failed"
      ? `<dt>Genra</dt><dd class="mono">${esc(act.f.detail)}</dd>`
      : act.s === "not_done"
        ? act.v.report.steps
            .filter((x) => x.error)
            .map((x) => `<dt>Genra</dt><dd class="mono">${esc(tr(x.title_vi, x.title_en))}: ${esc(x.error ?? "")}</dd>`)
            .join("")
        : "";
  return `<section class="card inset" id="details" aria-labelledby="details-title">
    <h3 class="overline" id="details-title">${esc(t("details.title"))}</h3>
    <dl class="details">
      ${findings}
      <dt>${esc(t("details.modules"))}</dt><dd>${modules}</dd>
      <dt>${esc(t("details.kind"))}</dt><dd>${esc(t(`kind.${rep.kind}`))}</dd>
      <dt>${esc(t("details.sha256"))}</dt><dd class="mono">${esc(rep.sha256)}</dd>
      ${extra}
    </dl>
  </section>`;
}

function reportPanel(): string {
  const rp = state.report;
  if (rp.status === "done") return `<div class="notice ok" role="status">${icon("ok")}<span>${esc(t("report.done"))}</span></div>`;
  if (!rp.open) return "";
  const sending = rp.status === "sending";
  return `<section class="card inset report" aria-labelledby="report-title">
    <h3 class="overline" id="report-title">${esc(t("report.title"))}</h3>
    <p class="muted caption" style="margin:0 0 10px">${esc(t("report.privacy"))}</p>
    <label for="report-note">${esc(t("report.note"))}</label>
    <textarea id="report-note" data-fid="report-note" maxlength="2000" placeholder="${esc(t("report.note.placeholder"))}">${esc(rp.note)}</textarea>
    ${rp.status === "error" ? `<div class="notice warn" role="alert">${icon("warn")}<span>${esc(t("report.error", { detail: why(rp.error) }))}</span></div>` : ""}
    <div class="actions" style="margin-top:10px">
      <button class="btn" data-action="report-send" data-fid="report-send"${sending ? " disabled" : ""}>${esc(sending ? t("report.sending") : t("report.send"))}</button>
      <button class="link" data-action="report-cancel" data-fid="report-cancel">${esc(t("report.cancel"))}</button>
    </div>
  </section>`;
}

function threatTitle(r: ScanResult): string {
  if (r.hash_only) return t("result.hash.title");
  if (r.report.verdict !== "malware") return t("result.suspicious.title");
  const fam = topFinding(r)?.family ?? "";
  const key = `result.title.${fam}`;
  const s = t(key);
  return s === key ? t("result.malware.title") : s;
}

/** What to do about a suspicious file, by kind: macro advice helps nobody with a program. */
function advice(r: ScanResult): string {
  const key = `result.advice.${topFinding(r)?.family ?? ""}`;
  const s = t(key);
  return s === key ? t("result.advice.other") : s;
}

function threatBullets(r: ScanResult): string[] {
  const fam = topFinding(r)?.family ?? "";
  const plain = [1, 2, 3].map((i) => `result.does.${fam}.${i}`).filter((k) => t(k) !== k);
  if (!r.hash_only && r.report.verdict === "malware" && plain.length) return plain.map((k) => t(k));
  if (r.hash_only) return [t("result.hash.text")];
  return [...new Set(r.report.findings.filter((f) => f.severity !== "info").map((f) => tr(f.message_vi, f.message_en)))];
}

function threatResult(r: ScanResult): string {
  const tn = tone(r);
  const a = state.act;
  const working = a.s === "working";
  const quarantineOnly = r.hash_only || a.s === "refused";
  const step = (txt: string, soon = false) =>
    `<li>${line("chevron-right", 14)}<span>${esc(txt)}${soon ? ` <span class="soon-tag">${esc(t("soon"))}</span>` : ""}</span></li>`;
  // Office documents are cleaned with their data kept; anything else (a shortcut, a script, an
  // archive, a program) has nothing to keep and is moved aside, and on a USB stick the worm's
  // other shortcuts go too and the hidden folders come back (machine/repair.rs, usb.rs).
  const office = /\.(docx?|docm|dotm?|xls[xmbt]?|xltm|xlam?|pptx?|pptm|ppsm?)$/i.test(r.name);
  // The real plan once it is computed (what will be cleaned, stopped, switched off); until then,
  // and if it cannot be computed, the general description of what the button does.
  const pv = state.plan?.path === r.path ? state.plan : null;
  const real = !quarantineOnly && pv?.status === "ready" && pv.preview && pv.preview.steps.length ? pv.preview : null;
  const generic = quarantineOnly
    ? step(t("result.plan.quarantine"))
    : office
      ? step(t("result.plan.replace")) + step(t("result.plan.machine")) + step(t("result.plan.verify"))
      : step(t("result.plan.quarantine")) + step(t("result.plan.traces")) + step(t("result.plan.usb")) + step(t("result.plan.verify_any"));
  const plan = real ? realPlan(real, step) : generic;
  const planNote =
    !quarantineOnly && pv?.status === "loading"
      ? `<p class="plan-note muted caption" role="status"><span class="spinner small" aria-hidden="true"></span>${esc(t("result.plan.loading"))}</p>`
      : real?.needs_excel
        ? `<p class="plan-note muted caption">${esc(t("result.plan.excel"))}</p>`
        : "";
  let status = "";
  if (working && a.what === "clean") status = progressBlock();
  if (a.s === "refused")
    status = `<div class="card inset warn-inset" role="alert"><h3>${esc(t("refused.title"))}</h3><p>${esc(t(`refused.${a.f.code}`))}</p><p class="muted">${esc(t("refused.kept"))}</p></div>`;
  else if (a.s === "not_done")
    status = `<div class="card inset warn-inset" role="alert"><h3>${esc(tr(a.v.report.title_vi, a.v.report.title_en))}</h3><p>${esc(
      tr(a.v.report.detail_vi, a.v.report.detail_en),
    )}</p></div>`;
  else if (a.s === "failed")
    status = `<div class="notice warn" role="alert">${icon("warn")}<span><strong>${esc(t("failed.title"))}.</strong> ${esc(
      a.f.code === "not_allowed" ? t("scan.error.not_allowed") : t("failed.text", { detail: why(a.f.detail) }),
    )}</span></div>`;
  // Not put back yet: the one thing to press is the undo the text speaks of.
  const stuck = a.s === "not_done" && !a.v.rolled_back ? a.v.report.group_id : "";
  const macros = ["macro", "downloader"].includes(topFinding(r)?.family ?? "");
  const cleanLabel = tn === "bad" ? t("result.clean") : !office ? t("result.quarantine") : t(macros ? "result.clean.macros" : "result.clean.office");
  const primary = stuck
    ? `<button class="btn primary with-icon" data-action="undo" data-type="group" data-id="${esc(stuck)}" data-fid="undo-stuck"${busyAttr(`undo:${stuck}`)}>${line("undo-2", 16)}${esc(t("done.undo"))}</button>`
    : quarantineOnly
    ? `<button class="btn primary" data-action="quarantine" data-fid="quarantine"${working ? " disabled" : ""}>${esc(
        working ? t("result.quarantining") : t("result.quarantine"),
      )}</button>`
    : `<button class="btn primary" data-action="clean" data-fid="clean"${working ? " disabled" : ""}>${esc(
        working ? t("result.cleaning") : cleanLabel,
      )}</button>`;
  return `<section class="card hero result ${tn === "bad" ? "danger" : "warning"}" aria-labelledby="res-title">
    ${icon(tn)}
    <div class="result-body">
      <div class="result-head">
        <span class="status-word ${tn}">${esc(statusWord(r))}</span>
        <h2 id="res-title">${esc(threatTitle(r))}</h2>
        <p>${esc(r.name)} · ${fmtSize(r.size)}</p>
      </div>
      <div><h3 class="overline">${esc(t(r.report.verdict === "malware" && !r.hash_only ? "result.what" : "result.why"))}</h3>
        <ul class="bullets ${tn}">${threatBullets(r).map((m) => `<li>${esc(m)}</li>`).join("")}</ul></div>
      ${tn === "warn" && !r.hash_only ? `<p class="flat">${esc(advice(r))}</p>` : ""}
      ${status || `<div class="card inset plan"><h3 class="overline">${esc(t(tn === "bad" ? "result.plan" : "result.plan.suspicious"))}</h3><ul class="steps">${plan}</ul>${planNote}</div>`}
      <div class="actions">
        ${primary}
        ${
          tn === "warn" && !stuck
            ? `<button class="btn" data-action="trust" data-path="${esc(r.path)}" data-fid="trust"${working ? " disabled" : busyAttr("trust")}>${esc(t("trust.action"))}</button>`
            : ""
        }
        <button class="link" data-action="details" data-fid="details" aria-expanded="${state.details}" aria-controls="details">${esc(
          t(state.details ? "result.details.hide" : "result.details"),
        )}</button>
        ${
          state.report.status === "done"
            ? ""
            : `<button class="link quiet push" data-action="report-open" data-fid="report-open" aria-expanded="${state.report.open}">${esc(t("result.report"))}</button>`
        }
      </div>
      ${state.details ? detailsPanel(r) : ""}
      ${reportPanel()}
    </div>
  </section>`;
}

/** Steps shown before the press; a long plan (many infected workbooks) ends with "và N bước khác". */
const PLAN_ROWS = 6;
function realPlan(p: api.PlanPreview, step: (txt: string) => string): string {
  const rows = p.steps.slice(0, PLAN_ROWS).map((s) => step(tr(s.title_vi, s.title_en)));
  const more = p.steps.length - PLAN_ROWS;
  if (more > 0) rows.push(step(t("result.plan.more", { n: more })));
  return rows.join("");
}

/** Computes the plan for a threat on screen; a result that is replaced meanwhile drops the answer. */
async function loadPlan(r: ScanResult) {
  if (r.hash_only || r.report.verdict === null || !["suspicious", "malware"].includes(r.report.verdict)) {
    state.plan = null;
    return;
  }
  state.plan = { path: r.path, status: "loading", preview: null };
  const mine = state.plan;
  try {
    const preview = await api.planRepair(r.path);
    if (state.plan !== mine) return;
    state.plan = { path: r.path, status: "ready", preview };
  } catch {
    if (state.plan !== mine) return;
    state.plan = { path: r.path, status: "error", preview: null };
  }
  if (state.scan.status === "done" && state.scan.result.path === r.path) render();
}

function progressBlock(): string {
  const p = state.repairProgress;
  const text =
    p?.phase === "step" && p.step
      ? t("repair.step", { n: p.step.index + 1, total: p.step.total, title: tr(p.step.title_vi, p.step.title_en) })
      : t("repair.planning");
  return `<div class="card inset plan" role="status"><div class="notice"><div class="spinner" aria-hidden="true"></div><span>${esc(text)}</span></div></div>`;
}

function removedWords(removed: string[]): string {
  return removed.some((x) => x.toLowerCase().includes("vba") || x.toLowerCase().includes("macro") || x.toLowerCase().includes("module"))
    ? t("done.macros")
    : removed.length
      ? removed.join(", ")
      : t("done.macros");
}

function doneResult(a: Extract<Act, { s: "repaired" }>): string {
  const d = a.done;
  const item = (tn: Tone, title: string, detail: string) =>
    `<li>${icon(tn)}<div><div class="step-title">${esc(title)}</div><div class="row-sub">${esc(detail)}</div></div></li>`;
  const items: string[] = [];
  if (d.xlstart.length) items.push(item("ok", t("done.xlstart"), t("done.xlstart.detail", { names: d.xlstart.join(", ") })));
  if (d.cleaned.length === 1) {
    const c = d.cleaned[0];
    items.push(
      item(
        "ok",
        t("done.clean", { name: c.name }),
        c.renamed ? t("done.clean.renamed", { removed: removedWords(c.removed), clean: c.clean_name }) : t("done.clean.inplace", { removed: removedWords(c.removed) }),
      ),
    );
  } else if (d.cleaned.length > 1) {
    items.push(item("ok", t("done.clean.many", { n: d.cleaned.length }), t("done.clean.many.detail", { name: d.cleaned[0].name, more: d.cleaned.length - 1 })));
  }
  const m = d.machine;
  const kind = repairKind(d);
  if (kind !== "left") items.push(item("ok", t(kind === "moved" ? "done.moved" : "done.quarantine"), t("done.quarantine.detail")));
  for (const k of ["stopped", "startup", "unlocked", "shown"] as const)
    if (m[k] > 0) items.push(item("ok", t(`done.${k}`), t(`done.${k}.detail`, { n: m[k] })));
  if (d.verified && kind === "cleaned") items.push(item("ok", t("done.verify"), t("done.verify.detail")));
  if (m.left > 0) items.push(item("warn", t("done.left"), t("done.left.detail", { n: m.left })));
  const machine = d.xlstart.length > 0 || m.stopped + m.startup + m.unlocked > 0;
  const first = d.cleaned[0];
  const next = nextFile();
  return `<section class="card hero result" aria-labelledby="res-title">
    ${icon(m.left > 0 ? "warn" : "ok")}
    <div class="result-body">
      <div class="result-head">
        <h2 id="res-title">${esc(t(m.left > 0 ? "done.title.partial" : kind === "moved" ? (machine ? "done.title.moved_machine" : "quarantined.title") : machine ? "done.title.machine" : "done.title"))}</h2>
        <p>${esc(m.left > 0 ? t("done.text.partial") : kind === "moved" ? t("quarantined.text", { name: d.name }) : t(machine ? "done.text.machine" : "done.text"))}</p>
      </div>
      <ul class="done-steps" data-fid="done-steps">${items.join("")}</ul>
      ${tellSender(first?.name ?? d.name, d.family)}
      ${next.text}
      ${a.error ? `<div class="notice warn" role="alert">${icon("warn")}<span>${esc(a.error)}</span></div>` : ""}
      <div class="actions">
        ${next.button}
        ${first ? `<button class="btn${next.button ? "" : " primary"}" data-action="reveal" data-path="${esc(first.clean_path)}" data-fid="reveal-clean">${esc(t("result.reveal"))}</button>` : ""}
        <button class="link with-icon" data-action="undo-repair" data-fid="undo-repair"${a.undoing ? " disabled" : ""}>${line("undo-2", 18)}${esc(t("done.undo"))}</button>
      </div>
    </div>
  </section>`;
}

/** After one file is dealt with: how many are left, and the way to the next one. */
function nextFile(): { text: string; button: string } {
  const n = remainingHits().length;
  if (!n) return { text: "", button: "" };
  return {
    text: `<div class="notice warn" role="status">${icon("warn")}<span>${esc(t("next.left", { n }))}</span></div>`,
    button: `<button class="btn primary" data-action="band-look" data-fid="next">${esc(t("next.button"))}</button>`,
  };
}

/** What the message calls the threat: the plain family name, else "mã độc" / "malware". */
function threatWords(family: string): string {
  const key = `family.${family}`;
  const named = t(key);
  const w = named === key ? t("message.threat") : named;
  return w.charAt(0).toLowerCase() + w.slice(1);
}

/** Mock 5: the note to tell the sender, and "Soạn lời nhắn" with a message ready to paste in Zalo. */
function tellSender(name: string, family: string): string {
  const c = state.compose;
  // Only sure malware is worth telling someone their computer may be infected; otherwise it is a question.
  const sure = state.scan.status === "done" && isSure(state.scan.result);
  if (!c.open)
    return `<div class="card inset tell">${line("message-square")}<span>${esc(t(sure ? "done.tell" : "done.ask"))}</span>
      <button class="btn small push" data-action="compose" data-name="${esc(name)}" data-family="${esc(family)}"${sure ? " data-sure" : ""} data-fid="compose">${esc(t("message.compose"))}</button></div>`;
  return `<section class="card inset compose" aria-labelledby="compose-title">
    <h3 class="overline" id="compose-title">${esc(t("message.title"))}</h3>
    <p class="muted caption" style="margin:0 0 10px">${esc(t("message.hint"))}</p>
    <textarea id="compose-text" data-fid="compose-text" rows="6" aria-labelledby="compose-title">${esc(c.text)}</textarea>
    <div class="actions" style="margin-top:10px">
      <button class="btn primary with-icon" data-action="compose-copy" data-fid="compose-copy">${line(c.copied ? "check" : "copy", 16)}${esc(t(c.copied ? "message.copied" : "message.copy"))}</button>
      <button class="link" data-action="compose-close" data-fid="compose-close">${esc(t("message.close"))}</button>
    </div>
    ${c.copied ? `<p class="muted caption" role="status" style="margin:8px 0 0">${esc(t("message.paste"))}</p>` : ""}
  </section>`;
}

/** Puts the text on the clipboard; older webviews without the async API copy the selected text. */
async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = root.querySelector<HTMLTextAreaElement>("#compose-text");
    if (!ta) return false;
    ta.select();
    return document.execCommand("copy");
  }
}

/** Mock 4: Excel holds what the repair must change. Nothing has changed yet. */
function excelResult(a: Extract<Act, { s: "excel" }>): string {
  const docs = a.v.open_documents;
  const lines = [
    docs.length ? t("excel.open", { n: docs.length, names: docs.join(", ") }) : t("excel.running"),
    t("excel.ask"),
    t("excel.never"),
  ];
  const waiting = a.continuing ? t("excel.continuing") : a.asked === "genra" ? t("excel.asked") : a.asked === "self" ? t("excel.self") : "";
  return `<section class="card hero result" aria-labelledby="res-title">
    <span class="excel-mark">${line("file-spreadsheet", 40)}</span>
    <div class="result-body">
      <div class="result-head"><h2 id="res-title">${esc(t("excel.title"))}</h2>${lines.map((x) => `<p>${esc(x)}</p>`).join("")}</div>
      <div class="card inset tell ok-tell">${icon("ok")}<span>${esc(t("excel.promise"))}</span></div>
      ${a.continuing ? progressBlock() : waiting ? `<div class="notice" role="status"><div class="spinner" aria-hidden="true"></div><span>${esc(waiting)}</span></div>` : ""}
      ${a.error ? `<div class="notice warn" role="alert">${icon("warn")}<span>${esc(a.error)}</span></div>` : ""}
      <div class="actions">
        <button class="btn primary" data-action="close-excel" data-fid="close-excel"${a.asked === "genra" || a.continuing ? " disabled" : ""}>${esc(t("excel.close"))}</button>
        <button class="btn" data-action="excel-self" data-fid="excel-self"${a.asked !== "none" || a.continuing ? " disabled" : ""}>${esc(t("excel.later"))}</button>
        <button class="link" data-action="excel-cancel" data-fid="excel-cancel"${a.continuing ? " disabled" : ""}>${esc(t("excel.cancel"))}</button>
      </div>
    </div>
  </section>`;
}

function quarantinedResult(q: api.Quarantined): string {
  const r = state.scan.status === "done" ? state.scan.result : null;
  const next = nextFile();
  const ask = !r || isSure(r);
  return `<section class="card hero result" aria-labelledby="res-title">
    ${icon("ok")}
    <div class="result-body">
      <div class="result-head"><h2 id="res-title">${esc(t("quarantined.title"))}</h2><p>${esc(t("quarantined.text", { name: q.name }))}</p></div>
      ${tellSender(q.name, r ? (topFinding(r)?.family ?? "") : "")}
      ${next.text}
      ${state.restoring === q.id ? confirmRestore(q.id) : ""}
      <div class="actions">
        ${next.button}
        <button class="btn${next.button ? "" : " primary"}" data-action="pick" data-fid="again">${esc(t("result.again"))}</button>
        <button class="link with-icon" data-action="${ask ? "restore-ask" : "undo"}" data-type="quarantine" data-id="${esc(q.id)}" data-fid="undo-q"${busyAttr(`undo:${q.id}`)}>${line("undo-2", 18)}${esc(t("history.restore"))}</button>
      </div>
    </div>
  </section>`;
}

/** Files that came while a repair was under way: said, kept, and one press away once it is over. */
function laterBlock(): string {
  const n = state.later.length;
  if (!n) return "";
  return `<div class="card inset tell">${line("file-check")}<span>${esc(t(repairBusy() ? "later.waiting" : "later.ready", { n }))}</span>${
    repairBusy() ? "" : `<button class="btn small push" data-action="later-open" data-fid="later-open">${esc(t("later.open"))}</button>`
  }</div>`;
}

/** "Đã kiểm tra 5 tệp · 1 tệp cần xử lý": files that need the user first, each one press away. */
function openedList(): string {
  const { items, running, all } = state.opened;
  const done = items.filter((i) => i.result || i.error).length;
  const open = new Set(remainingHits().map((h) => h.path));
  const rank = (i: Opened) => (i.result && isThreat(i.result) ? (isSure(i.result) ? 0 : 1) : i.error ? 2 : i.result?.not_checked.length ? 3 : i.result ? 4 : 5);
  const sorted = items.map((i, at) => ({ i, at })).sort((a, b) => rank(a.i) - rank(b.i) || a.at - b.at).map((x) => x.i);
  const bad = items.filter((i) => open.has(i.path)).length;
  const unsure = items.filter((i) => (i.error && i.error !== "not_a_file") || i.result?.not_checked.length).length;
  const tn: Tone = items.some((i) => open.has(i.path) && i.result && isSure(i.result)) ? "bad" : bad ? "warn" : unsure ? "soon" : "ok";
  const shown = all ? sorted : sorted.slice(0, Math.max(LIST_ROWS, items.filter((i) => rank(i) < 2).length));
  const rows = shown
    .map((i, n) => {
      const r = i.result;
      const threat = !!r && isThreat(r);
      const partial = !!r && !threat && r.not_checked.length > 0;
      const said = r
        ? threat && !open.has(i.path)
          ? t("list.handled")
          : partial
            ? t("status.partial")
            : [statusWord(r), threat && !r.hash_only ? familyName(topFinding(r)?.family ?? "") : ""].filter(Boolean).join(" · ")
        : i.error === "not_a_file"
          ? t("list.folder")
          : i.error
            ? i.error === "too_large"
              ? t("scan.error.too_large")
              : why(i.error)
            : t("list.waiting");
      const mark = !r && !i.error ? '<span class="spinner small" aria-hidden="true"></span>' : icon(r && threat ? tone(r) : partial || i.error ? "soon" : "ok");
      const act = open.has(i.path) ? `<button class="link" data-action="hit-open" data-path="${esc(i.path)}" data-fid="list-${n}">${esc(t("hits.open"))}<span class="sr-only"> ${esc(baseName(i.path))}</span></button>` : "<span></span>";
      return `<li class="row">${mark}<div class="row-text"><div class="row-name" title="${esc(i.path)}">${esc(baseName(i.path))}</div><div class="row-sub">${esc(said)}</div></div>${act}</li>`;
    })
    .join("");
  const more =
    items.length > shown.length || all
      ? `<button class="link quiet" data-action="list-all" data-fid="list-all">${esc(all ? t("history.less") : t("history.more", { n: items.length }))}</button>`
      : "";
  const title = running ? t("list.running", { done, n: items.length }) : bad ? t("list.bad", { n: items.length, bad }) : unsure ? t("list.unsure", { n: items.length, unsure }) : t("list.clear", { n: items.length });
  return `<section class="card hits" aria-labelledby="list-title">
    <div class="list-head">${running ? '<div class="spinner" aria-hidden="true"></div>' : icon(tn)}<h2 id="list-title">${esc(title)}</h2></div>
    <ul class="rows">${rows}</ul>${more}
  </section>`;
}

function scanPage(): string {
  const s = state.scan;
  const a = state.act;
  let body = "";
  let showDrop = true;
  if (a.s === "repaired") {
    body = doneResult(a);
    showDrop = false;
  } else if (a.s === "excel") {
    body = excelResult(a);
    showDrop = false;
  } else if (a.s === "quarantined") {
    body = quarantinedResult(a.q);
    showDrop = false;
  } else if (s.status === "list") {
    body = openedList();
  } else if (s.status === "busy") {
    body = s.slow
      ? `<section class="card hero result info">${line("lock", 40)}<div class="result-body"><div class="result-head"><h2>${esc(t("scan.waiting"))}</h2><p>${esc(
          t("scan.waiting.hint"),
        )}</p></div><div class="notice"><div class="spinner" aria-hidden="true"></div><span>${esc(t("scan.busy", { name: s.name }))}</span></div></div></section>`
      : `<section class="card hero"><div class="notice"><div class="spinner" aria-hidden="true"></div><span>${esc(t("scan.busy", { name: s.name }))}</span></div></section>`;
  } else if (s.status === "error") {
    const known = ["too_large", "not_a_file", "not_allowed"];
    const msg = known.includes(s.code) ? t(`scan.error.${s.code}`) : t("scan.error.other", { detail: why(s.detail) });
    body = `<section class="card hero result warning" aria-labelledby="res-title">${icon("warn")}
      <div class="result-body"><div class="result-head"><h2 id="res-title">${esc(t("scan.error.title"))}</h2><p>${esc(msg)}</p></div>${known.includes(s.code) ? "" : tech(s.detail)}</div></section>`;
  } else if (s.status === "done") {
    if (isThreat(s.result)) {
      body = threatResult(s.result);
      showDrop = false;
    } else body = safeResult(s.result);
  }
  return `<h1 tabindex="-1">${esc(t("scan.title"))}</h1>
    ${noticeBlock()}
    <div class="stack">${showDrop ? dropZone() : ""}<div role="status" aria-live="polite">${body}</div>${laterBlock()}</div>`;
}

// ---------- Máy của bạn (mock 6)

// Red is kept for malware (brand-system.md §2): a setting that is off is amber, first in the list.
const healthTone = (st: api.HealthStatus): Tone => (st === "unknown" ? "soon" : st === "bad" ? "warn" : st);
const verdictToneOf = (v: api.StartupItem["verdict"]): Tone => (v === "unknown" ? "soon" : v);

function skeletonRows(n: number): string {
  return Array.from({ length: n }, () => `<li class="row skel-row" aria-hidden="true"><span class="skel dot"></span><div class="row-text"><span class="skel bar"></span><span class="skel bar short"></span></div><span></span></li>`).join("");
}

/** A row that says what is being read while it loads, so a slow PC never shows an empty card. */
function loadingRow(what: string): string {
  return `<li class="row loading-row"><span class="spinner" aria-hidden="true"></span><div class="row-text"><div class="row-name">${esc(what)}</div><div class="row-sub">${esc(t("machine.loading.hint"))}</div></div></li>`;
}

function startupRow(s: api.StartupItem, i: number): string {
  const who = [s.publisher, s.signed === true ? t("machine.signed") : s.signed === false ? t("machine.unsigned") : ""].filter(Boolean).join(" · ");
  const busy = state.machineBusy === s.id;
  const off = s.can_disable
    ? `<button class="link" data-action="startup-off" data-id="${esc(s.id)}" data-fid="startup-off-${i}"${busy || state.machineBusy ? " disabled" : ""}>${esc(busy ? t("machine.off.busy") : t("machine.off"))}<span class="sr-only"> ${esc(s.name)}</span></button>`
    : "";
  return `<li class="row startup">${icon(verdictToneOf(s.verdict))}<div class="row-text">
      <div class="row-name">${esc(s.name)} <span class="muted loc" title="${esc(s.location)}">(${esc(shortFolder(s.location))})</span></div>
      <div class="row-sub">${esc([who, tr(s.reason_vi, s.reason_en)].filter(Boolean).join(" · "))}</div>
      <div class="row-sub mono cmd" title="${esc(s.command)}">${esc(s.command)}</div>
    </div>${off}</li>`;
}

function machinePage(): string {
  const m = state.machine;
  const r = state.rules;
  const row = (tn: Tone, name: string, detail: string, right = "") =>
    `<li class="row">${icon(tn)}<div class="row-text"><div class="row-name">${esc(name)}</div><div class="row-sub">${esc(detail)}</div></div>${right}</li>`;
  const rulesDetail = r
    ? r.source === "installed"
      ? t("machine.rules.installed", { version: r.version, hashes: nf(r.hashes), when: r.last_ok ? relTime(r.last_ok) : "—" })
      : t("machine.rules.bundled", { version: r.version })
    : "";
  const loading = !m && (state.machineLoading || !state.machineError);
  const look = m ? attention(m.health) : [];
  const todo = m ? look.length + m.startup.filter((s) => s.can_disable).length : 0;
  const sub = loading ? t("machine.loading") : m ? (todo ? t("machine.sub.todo", { n: todo }) : t("machine.sub.ok")) : t("machine.error", { detail: why(state.machineError) });

  const cards = m
    ? look
        .map((h) => {
          const busy = !!h.fix && state.machineBusy === h.fix;
          return `<section class="card warning attention" aria-labelledby="fix-${esc(h.id)}">${icon(healthTone(h.status))}
          <div class="row-text"><h2 class="attention-title" id="fix-${esc(h.id)}">${esc(tr(h.title_vi, h.title_en))}</h2><p>${esc(tr(h.detail_vi, h.detail_en))}</p></div>
          ${h.fix ? `<button class="btn primary" data-action="fix" data-fix="${esc(h.fix)}" data-fid="fix-${esc(h.id)}"${state.machineBusy ? " disabled" : ""}>${esc(busy ? t("machine.fix.busy") : t("machine.fix"))}</button>` : ""}</section>`;
        })
        .join("")
    : "";
  const health = m
    ? m.health
        .filter((h) => !look.includes(h))
        .map((h) => row(healthTone(h.status), tr(h.title_vi, h.title_en), tr(h.detail_vi, h.detail_en)))
        .join("")
    : loading
      ? loadingRow(t("machine.loading.health")) + skeletonRows(2)
      : "";

  let startup = "";
  if (m) {
    const items = m.startup;
    const needs = items.filter((s) => s.verdict !== "ok");
    const fine = items.filter((s) => s.verdict === "ok");
    const shown = state.startupAll ? items : needs;
    const list = shown.map((s, i) => startupRow(s, i)).join("");
    const more = fine.length
      ? `<button class="link quiet" data-action="startup-all" data-fid="startup-all">${esc(state.startupAll ? t("machine.startup.less") : t("machine.startup.more", { n: fine.length }))}</button>`
      : "";
    startup = items.length
      ? `${list ? `<ul class="rows">${list}</ul>` : `<p class="empty">${esc(t("machine.startup.fine", { n: fine.length }))}</p>`}${more}`
      : `<p class="empty">${esc(t("machine.startup.empty"))}</p>`;
  } else if (loading) startup = `<ul class="rows">${loadingRow(t("machine.loading.startup"))}${skeletonRows(2)}</ul>`;

  const guardIcon: Record<api.GuardPlace["kind"], string> = { downloads: "folder", zalo: "message-square", usb: "hard-drive" };
  const places: api.GuardPlace[] = m?.guard ?? [
    { kind: "downloads", paths: [] },
    { kind: "zalo", paths: [] },
    { kind: "usb", paths: [] },
  ];
  const guard = places
    .map((g) => {
      const where = g.kind === "usb"
        ? g.paths.length
          ? t("machine.guard.usb.now", { names: g.paths.map(baseName).join(", ") })
          : t("machine.guard.usb.none")
        : g.paths.length
          ? shortFolder(g.paths[0])
          : m
            ? t("machine.guard.missing")
            : "";
      return `<li class="row">${line(guardIcon[g.kind], 18)}<div class="row-text"><div class="row-name">${esc(t(`machine.guard.${g.kind}`))}</div><div class="row-sub">${esc(
        [t("machine.guard.detail"), where].filter(Boolean).join(" · "),
      )}</div></div>${guardWord(g)}</li>`;
    })
    .join("");

  const n = state.machineNotice;
  const notice = n
    ? `<div class="notice ${n.tone}" role="status">${icon(n.tone)}<span>${esc(n.text)}${tech(n.detail)}</span>${
        n.undo ? `<button class="link with-icon" data-action="undo" data-type="${n.undo.type}" data-id="${esc(n.undo.id)}" data-fid="machine-undo"${busyAttr(`undo:${n.undo.id}`)}>${line("undo-2", 16)}${esc(t("history.undo"))}</button>` : ""
      }</div>`
    : "";
  return `<h1 tabindex="-1">${esc(t("machine.title"))}</h1>
    <p class="page-sub" aria-live="polite">${esc(sub)}</p>
    ${notice}
    <div class="stack">
      ${cards}
      <section class="card" aria-labelledby="m-health" aria-busy="${loading}"><h2 class="overline" id="m-health">${esc(t("machine.health"))}</h2>
        <ul class="rows">${r ? row(r.source === "installed" ? "ok" : "warn", t("machine.rules"), rulesDetail) : skeletonRows(1)}${health}</ul></section>
      <section class="card" aria-labelledby="m-startup" aria-busy="${loading}"><h2 class="overline" id="m-startup">${esc(t("machine.startup"))}</h2>${startup}</section>
      <section class="card" aria-labelledby="m-guard"><h2 class="overline" id="m-guard">${esc(t("machine.guard"))}</h2>
        <ul class="rows">${guard}</ul></section>
    </div>`;
}

/** The live state of one guarded place on "Máy của bạn". */
function guardWord(g: api.GuardPlace): string {
  const s = state.guard;
  if (!s) return "";
  if (!s.on) return `<span class="status-word soon">${esc(t("machine.guard.off"))}</span>`;
  if (g.kind === "usb") {
    if (s.scanning) return `<span class="status-word ok">${esc(t("machine.guard.scanning"))}</span>`;
    return `<span class="status-word ok">${esc(t("machine.guard.usb.on"))}</span>`;
  }
  const watched = g.paths.some((p) => s.folders.includes(p));
  return watched ? `<span class="status-word ok">${esc(t("machine.guard.on"))}</span>` : "";
}

// ---------- Cài đặt

function guardToggle(): string {
  const g = state.guard;
  return `<label class="toggle"><input type="checkbox" name="guard" data-fid="guard"${g?.on ? " checked" : ""}${state.pending.has("guard") || !g ? " disabled" : ""}>
    <span class="switch" aria-hidden="true"></span>
    <span><span class="toggle-title">${esc(t("settings.guard"))}</span><span class="row-sub">${esc(t("settings.guard.text"))}</span></span></label>`;
}

/** "Mở cùng máy": Genra starts in the tray at login, so the guard needs no one to open it. */
function autostartToggle(): string {
  const a = state.autostart;
  return `<label class="toggle"><input type="checkbox" name="autostart" data-fid="autostart"${a?.on ? " checked" : ""}${state.pending.has("autostart") || !a ? " disabled" : ""}>
    <span class="switch" aria-hidden="true"></span>
    <span><span class="toggle-title">${esc(t("settings.autostart"))}</span><span class="row-sub">${esc(
      a?.error ? t("settings.autostart.error", { detail: why(a.error) }) : t("settings.autostart.text"),
    )}</span></span></label>`;
}

/** ADR 0004 step 5; shown only in builds where the lookup can run (lookup.rs, AVAILABLE). */
function onlineLookupToggle(): string {
  const o = state.onlineLookup;
  if (!o?.available) return "";
  return `<label class="toggle"><input type="checkbox" name="online_lookup" data-fid="online-lookup"${o.on ? " checked" : ""}${state.pending.has("online-lookup") ? " disabled" : ""}>
    <span class="switch" aria-hidden="true"></span>
    <span><span class="toggle-title">${esc(t("settings.online_lookup"))}</span><span class="row-sub">${esc(t("settings.online_lookup.text"))}</span></span></label>`;
}

/** Windows only: the Explorer right-click entry, on by default. */
function shellMenuToggle(): string {
  const m = state.shellMenu;
  if (!m?.supported) return "";
  return `<label class="toggle"><input type="checkbox" name="shell_menu" data-fid="shell-menu"${m.on ? " checked" : ""}${state.pending.has("shell-menu") ? " disabled" : ""}>
    <span class="switch" aria-hidden="true"></span>
    <span><span class="toggle-title">${esc(t("settings.shell_menu"))}</span><span class="row-sub">${esc(
      m.error ? t("settings.shell_menu.error", { detail: why(m.error) }) : t("settings.shell_menu.text"),
    )}</span></span></label>`;
}

function trustedCard(): string {
  const rows = state.trusted
    .map(
      (f) => `<li class="row"><div class="row-text"><div class="row-name">${esc(f.name)}</div><div class="row-sub">${esc(fmtWhen(f.at))}</div></div>
        <button class="link" data-action="untrust" data-sha="${esc(f.sha256)}" data-fid="untrust-${esc(f.sha256.slice(0, 12))}"${busyAttr(`untrust:${f.sha256}`)}>${esc(t("trust.remove"))}<span class="sr-only"> ${esc(f.name)}</span></button></li>`,
    )
    .join("");
  return `<section class="card" aria-labelledby="trusted-title"><h3 id="trusted-title">${esc(t("trust.title"))}</h3>
    <p class="muted flat">${esc(t("trust.text"))}</p>${rows ? `<ul class="rows">${rows}</ul>` : `<p class="empty">${esc(t("trust.empty"))}</p>`}</section>`;
}

function settingsPage(): string {
  const radio = (name: string, value: string, label: string, checked: boolean) =>
    `<label class="choice"><input type="radio" name="${name}" value="${value}" data-fid="${name}-${value}"${checked ? " checked" : ""}><span>${esc(label)}</span></label>`;
  const r = state.rules;
  const checked = r?.last_try
    ? `${relTime(r.last_try)}${r.last_error ? ` · ${t("settings.rules.checked.failed")}` : ""}`
    : t("settings.rules.checked.never");
  const link = (which: string, label: string) =>
    `<button class="link with-icon" data-action="link" data-which="${which}" data-fid="link-${which}">${esc(label)}${line("external-link", 14)}</button>`;
  return `<h1 tabindex="-1">${esc(t("settings.title"))}</h1>
    <div class="stack">
      <section class="card"><fieldset><legend>${esc(t("settings.theme"))}</legend><div class="choices">
        ${(["system", "light", "dark"] as Theme[]).map((v) => radio("theme", v, t(`settings.theme.${v}`), state.theme === v)).join("")}
      </div></fieldset></section>
      <section class="card"><fieldset><legend>${esc(t("settings.lang"))}</legend><div class="choices">
        ${radio("lang", "vi", "Tiếng Việt", getLang() === "vi")}${radio("lang", "en", "English", getLang() === "en")}
      </div></fieldset></section>
      <section class="card"><h3>${esc(t("settings.guarding"))}</h3>
        ${guardToggle()}
        ${autostartToggle()}
        ${shellMenuToggle()}
      </section>
      <section class="card"><h3>${esc(t("settings.privacy"))}</h3><p class="flat">${esc(t("settings.privacy.text"))}</p>
        <label class="toggle"><input type="checkbox" name="send_hashes" data-fid="send-hashes"${state.settings.send_hashes ? " checked" : ""}${state.pending.has("send-hashes") || !state.loaded.settings ? " disabled" : ""}>
          <span class="switch" aria-hidden="true"></span>
          <span><span class="toggle-title">${esc(t("settings.send_hashes"))}</span><span class="row-sub">${esc(t("settings.send_hashes.text"))}</span></span></label>
        ${onlineLookupToggle()}
        <div class="install-id">
          <div class="row-text"><span class="toggle-title" id="install-id-label">${esc(t("settings.install_id"))}</span>
            <code class="mono" aria-labelledby="install-id-label" data-fid="install-id">${state.installId ? esc(state.installId) : '<span class="skel bar inline" aria-label="…"></span>'}</code>
            <span class="row-sub">${esc(t("settings.install_id.text"))}</span></div>
          <button class="btn with-icon" data-action="copy-id" data-fid="copy-id"${state.installId ? "" : " disabled"}>${line("copy", 16)}${esc(
            state.copied ? t("settings.install_id.copied") : t("settings.install_id.copy"),
          )}</button>
        </div>
      </section>
      ${trustedCard()}
      <section class="card"><h3>${esc(t("settings.rules"))}</h3>
        ${
          r
            ? `<dl class="details">
          <dt>${esc(t("settings.rules.version"))}</dt><dd>${r.version} · ${r.rules}</dd>
          <dt>${esc(t("settings.rules.source"))}</dt><dd>${esc(t(`settings.rules.source.${r.source}`))}</dd>
          <dt>${esc(t("settings.rules.published"))}</dt><dd>${esc(isNaN(Date.parse(r.published)) ? r.published : fmtWhen(Date.parse(r.published) / 1000))}</dd>
          ${r.expires ? `<dt>${esc(t("settings.rules.expires"))}</dt><dd>${esc(fmtDate(r.expires))}</dd>` : ""}
          <dt>${esc(t("settings.rules.hashes"))}</dt><dd>${nf(r.hashes)}</dd>
          <dt>${esc(t("settings.rules.checked"))}</dt><dd>${esc(checked)}</dd>
        </dl>`
            : `<ul class="rows">${skeletonRows(2)}</ul>`
        }
      </section>
      <section class="card"><h3>${esc(t("settings.about"))}</h3><p class="muted flat">${esc(t("settings.about.text", { app: state.appVersion }))}</p>
        ${
          state.update
            ? `<div class="update-row"><span class="row-text"><span class="toggle-title">${esc(t("update.available", { version: state.update.version }))}</span>
            <span class="row-sub">${esc(state.updating === "error" ? t("update.failed") : t("update.text"))}</span></span>
            <button class="btn primary" data-action="install-update" data-fid="install-update"${state.updating === "busy" ? " disabled" : ""}>${esc(
              state.updating === "busy" ? t("update.installing") : t("update.install"),
            )}</button></div>`
            : ""
        }
        <div class="actions links">${link("privacy", t("settings.privacy_link"))}${link("terms", t("settings.terms_link"))}${link("source", t("settings.source_link"))}</div>
      </section>
    </div>`;
}

function page(): string {
  switch (state.page) {
    case "overview":
      return overview();
    case "scan":
      return scanPage();
    case "machine":
      return machinePage();
    case "settings":
      return settingsPage();
  }
}

// ---------- render (keeps keyboard focus across re-renders by data-fid)

const root = document.getElementById("app")!;

/** The changelog section of the new version, as headings and bullets (release-notes.py output:
 * a summary line, "### Added" headings, "- " bullets wrapped onto indented lines). */
function parseNotes(md: string): { summary: string; sections: { title: string; items: string[] }[] } {
  const sections: { title: string; items: string[] }[] = [];
  const summary: string[] = [];
  for (const raw of md.split(/\r?\n/)) {
    const line = raw.trimEnd();
    const h = line.match(/^#{2,4}\s+(.*)$/);
    if (h) {
      sections.push({ title: h[1], items: [] });
    } else if (/^\s*[-*]\s+/.test(line)) {
      if (!sections.length) sections.push({ title: "", items: [] });
      sections[sections.length - 1].items.push(line.replace(/^\s*[-*]\s+/, ""));
    } else if (line.trim()) {
      const cur = sections[sections.length - 1];
      if (cur?.items.length && /^\s+/.test(line)) cur.items[cur.items.length - 1] += " " + line.trim();
      else if (!sections.length) summary.push(line.trim());
    }
  }
  const clean = (x: string) => x.replace(/`([^`]*)`/g, "$1").replace(/\*\*([^*]*)\*\*/g, "$1");
  return {
    summary: clean(summary.join(" ")),
    sections: sections.filter((x) => x.items.length).map((x) => ({ title: clean(x.title), items: x.items.map(clean) })),
  };
}

/** The updater's notes are one entry per language, {"vi": …, "en": …, …} (scripts/whats-new.py);
 * older releases sent the changelog itself. Picks the window's language, then Vietnamese, then English,
 * then whatever exists, so a new language needs only its file. */
function userNotes(raw: string): string {
  try {
    const v = JSON.parse(raw) as Record<string, string>;
    if (v && typeof v === "object") return v[getLang()] ?? v.vi ?? v.en ?? Object.values(v)[0] ?? "";
  } catch {
    /* plain text */
  }
  return raw;
}

/** "Genra AV Updater": shown once per launch when a version the user has not closed with × exists.
 * Later (left) asks again next launch; × (top right) stays quiet until a newer version or Settings. */
function updateDialog(): string {
  const u = state.update;
  if (!state.updateDialog || !u) return "";
  const notes = parseNotes(userNotes(u.notes ?? ""));
  const busy = state.updating === "busy";
  const whatsNew = notes.sections.length
    ? `<div class="whats-new" tabindex="0" aria-label="${esc(t("update.dialog.new"))}"><h3 class="overline">${esc(t("update.dialog.new"))}</h3>${notes.sections
        .map((x) => `${x.title ? `<h4>${esc(x.title)}</h4>` : ""}<ul>${x.items.map((i) => `<li>${esc(i)}</li>`).join("")}</ul>`)
        .join("")}</div>`
    : "";
  return `<div class="modal-backdrop">
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="upd-title" aria-describedby="upd-head">
      <div class="modal-bar"><span id="upd-title">${esc(t("update.dialog.title"))}</span>
        <button class="icon-btn" data-action="update-dismiss" data-fid="upd-x" aria-label="${esc(t("update.dialog.dismiss"))}" title="${esc(t("update.dialog.dismiss"))}">${line("x", 16)}</button></div>
      <div class="modal-body">
        <div class="modal-head" id="upd-head">${mark}<div><h2>${esc(t("update.dialog.headline", { version: u.version }))}</h2>
          <p>${esc(state.updating === "error" ? t("update.failed") : t("update.dialog.summary", { current: state.appVersion || "—" }))}</p>${
            notes.summary ? `<p class="muted">${esc(notes.summary)}</p>` : ""
          }</div></div>
        ${whatsNew}
      </div>
      <div class="modal-actions">
        <button class="btn" data-action="update-later" data-fid="upd-later"${busy ? " disabled" : ""}>${esc(t("update.dialog.later"))}</button>
        <button class="btn primary" data-action="install-update" data-fid="upd-install"${busy ? ' disabled aria-busy="true" data-busy="true"' : ""}>${esc(
          busy ? t("update.installing") : t("update.dialog.install"),
        )}</button>
      </div>
    </div>
  </div>`;
}

/** What a screen reader hears of a scan: when it starts, waits for permission and ends, not each file. */
function spoken(): string {
  const q = state.quick;
  if (q.running) return t(q.waiting ? "band.waiting.title" : q.scope === "full" ? "band.running.full" : q.scope === "folder" ? "band.running.folder" : "band.running.title");
  const r = q.result;
  if (!r) return "";
  return r.hits.length ? t("history.quick.hits", { files: nf(r.files_seen), hits: r.hits.length }) : t(r.stopped ? "history.quick.stopped" : r.unchecked ? "history.quick.unchecked" : "history.quick.safe", { files: nf(r.files_seen), n: nf(r.unchecked) });
}

/** Lies over whatever is on screen while a file is held above the window; nothing under it changes
 * until the file is let go. */
const dropLayer = () => (state.dragOver ? `<div class="drop-layer" aria-hidden="true"><div>${line("file-check", 40)}<p>${esc(t("scan.drop.release"))}</p></div></div>` : "");

/** The tray icon shows whether files wait, since the window is closed most of the time. */
let toldWaiting = 0;
function tellTray() {
  if (!state.loaded.history || state.quick.running) return;
  const n = new Set([...remainingHits().map((h) => h.path), ...pendingItems().map((p) => p.item.path)]).size;
  if (n === toldWaiting) return;
  toldWaiting = n;
  void api.setWaiting(n).catch(() => {});
}

function render(focusHeading = false) {
  tellTray();
  const active = document.activeElement as HTMLElement | null;
  const fid = active?.dataset?.fid;
  // A mouse click should not leave a keyboard focus ring behind after the re-render.
  const ring = !!active?.matches(":focus-visible");
  const scrollTop = root.querySelector(".main")?.scrollTop ?? 0;
  const next = document.createElement("template");
  next.innerHTML = `<div class="shell"${state.updateDialog ? " inert" : ""}>${sidebar()}<main class="main"><div class="page">${page()}</div></main></div><div class="sr-only" role="status">${esc(spoken())}</div>${dropLayer()}${updateDialog()}`;
  morphChildren(root, next.content);
  const main = root.querySelector<HTMLElement>(".main")!;
  if (focusHeading) {
    main.scrollTop = 0;
    root.querySelector<HTMLElement>("h1")?.focus();
  } else {
    main.scrollTop = scrollTop;
    // Only when the focused control was replaced; one that stayed keeps its focus by itself.
    if (fid && document.activeElement !== active) root.querySelector<HTMLElement>(`[data-fid="${fid}"]`)?.focus({ preventScroll: true, focusVisible: ring } as FocusOptions);
  }
}

function go(p: Page) {
  state.page = p;
  state.notice = null;
  state.restoring = "";
  if (p === "scan" && (state.act.s === "repaired" || state.act.s === "quarantined")) {
    state.act = { s: "idle" };
    state.scan = { status: "idle" };
  }
  if (p === "overview") void refreshHistory();
  if (p === "machine") {
    state.machineNotice = null;
    if (!state.machine && !state.machineLoading) void loadMachine(false);
  }
  render(true);
}

// ---------- actions

async function refreshHistory() {
  try {
    state.history = await api.history();
    render();
  } catch {
    /* the list stays as it was */
  }
}

async function refreshRules() {
  try {
    state.rules = await api.rulesInfo();
    render();
  } catch {
    /* keep the last known */
  }
}

function resetResult() {
  state.act = { s: "idle" };
  state.compose = { open: false, text: "", copied: false };
  state.details = false;
  state.report = { open: false, note: "", status: "idle", error: "" };
  state.notice = null;
}

/** A repair is running or waits for Excel: nothing else takes its screen, or it would stop short. */
const repairBusy = () => state.act.s === "working" || state.act.s === "excel";

const scanPath = (path: string) => openFiles([path]);

/** Files handed over by File Explorer; true when there were any. */
async function takeOpened(): Promise<boolean> {
  const paths = await api.takeOpened().catch(() => [] as string[]);
  if (paths.length) void openFiles(paths, true);
  return paths.length > 0;
}

/** Checks the files the user asked for: one gets its own result, several get a list, folders are
 * scanned. `join`: files that come one by one but were picked together. */
async function openFiles(paths: string[], join = false) {
  const o = state.opened;
  if (repairBusy()) {
    for (const p of paths) if (!state.later.includes(p)) state.later.push(p);
    state.page = "scan";
    return render();
  }
  const together = join && o.items.length > 0 && (o.running || Date.now() - o.at < TOGETHER_MS);
  if (!together) Object.assign(o, { items: [], all: false });
  for (const path of paths) if (!o.items.some((i) => i.path === path)) o.items.push({ path });
  o.at = Date.now();
  state.page = "scan";
  resetResult();
  if (o.items.length > 1) state.scan = { status: "list" };
  if (together && o.running) return render();

  const token = ++scanToken;
  // Its own count: looking at a file already found meanwhile must not end the check of the others.
  const run = ++openRun;
  o.running = true;
  render(true);
  for (let item = o.items[0]; item; item = o.items.find((i) => !i.result && !i.error) as Opened) {
    if (o.items.length === 1 && token === scanToken) {
      state.scan = { status: "busy", name: baseName(item.path), slow: false, token };
      render();
    }
    // Reading a file in Downloads/Desktop/Documents can wait on the macOS permission prompt.
    const slow = setTimeout(() => {
      if (state.scan.status === "busy" && state.scan.token === token) {
        state.scan.slow = true;
        render();
      }
    }, PERMISSION_WAIT_MS);
    try {
      item.result = await api.scanFile(item.path);
    } catch (e) {
      item.error = String(e) || "?";
    }
    clearTimeout(slow);
    if (run !== openRun) return;
    o.at = Date.now();
    if (state.scan.status === "list") render();
  }
  o.running = false;
  finishOpened(token === scanToken);
}

/** `shown`: the screen is still this check's; otherwise the user is looking at another file. */
function finishOpened(shown: boolean) {
  const { items } = state.opened;
  const folders = items.filter((i) => i.error === "not_a_file").map((i) => i.path);
  if (items.length === 1 && !folders.length) {
    // Deleted or moved by the user since it was found: nothing waits there any more.
    if (reason(items[0].error ?? "") === "gone") state.quick.handled.add(items[0].path);
    if (!shown) return void refreshHistory();
    const { result, error = "" } = items[0];
    if (result) {
      state.scan = { status: "done", result };
      void loadPlan(result);
    } else state.scan = { status: "error", code: ["too_large", "not_allowed"].includes(error) ? error : "other", detail: error };
  } else {
    // They wait on Tổng quan too, so looking at one does not lose the others.
    const found = items.flatMap((i) => (i.result && isThreat(i.result) ? [i.result] : []));
    const paths = new Set(found.map((r) => r.path));
    state.guardHits = [...found, ...state.guardHits.filter((h) => !paths.has(h.path))];
    for (const p of paths) state.quick.handled.delete(p);
    if (shown) state.scan = { status: "list" };
  }
  if (folders.length) void openFolders(folders, shown && folders.length === items.length);
  render(shown);
  void refreshHistory();
}

/** Folders dropped on the window: the custom scan, without going through its card. */
async function openFolders(folders: string[], alone: boolean) {
  if (alone) {
    state.scan = { status: "idle" };
    state.page = "overview";
  }
  if (state.quick.running) {
    state.notice = { tone: "warn", text: t("list.folder.busy") };
    return render();
  }
  state.custom.folders = folders;
  await startQuick("folder");
}

/** Shows a file already checked. While a repair is under way its own screen stays (and shows). */
function showResult(result: ScanResult) {
  state.page = "scan";
  if (repairBusy()) return;
  scanToken++;
  resetResult();
  state.scan = { status: "done", result };
  void loadPlan(result);
}

async function pick() {
  try {
    const picked = await api.pickFile();
    if (picked) await scanPath(picked);
  } catch (e) {
    state.scan = { status: "error", code: "other", detail: String(e) };
    render();
  }
}

/** Paths a finished repair dealt with, so the band stops listing them. */
function markHandled(v: RepairDone, path: string) {
  // A program Windows would not let go of is still there.
  if (repairKind(v) !== "left") state.quick.handled.add(path);
  for (const c of v.cleaned) state.quick.handled.add(c.original_path);
}

function applyRepairView(v: RepairView, path: string) {
  state.repairProgress = null;
  if (v.state === "done") {
    state.act = { s: "repaired", done: v, undoing: false, error: "" };
    markHandled(v, path);
    state.machine = null;
  } else if (v.state === "needs_excel") {
    const prev = state.act.s === "excel" && state.act.v.group_id === v.group_id ? state.act : null;
    state.act = { s: "excel", v, path, asked: prev?.asked ?? "none", continuing: false, error: "" };
    watchExcel();
  } else state.act = { s: "not_done", v };
}

async function clean() {
  const s = state.scan;
  if (s.status !== "done") return;
  const path = s.result.path;
  // Another file opened meanwhile (dropped, right-click "Kiểm tra bằng Genra AV"): the repair
  // still finishes and goes to the history, but it does not take over the new file's screen.
  const token = scanToken;
  state.act = { s: "working", what: "clean" };
  state.repairProgress = null;
  render();
  try {
    const v = await api.repairFile(path);
    if (token !== scanToken) return void refreshHistory();
    applyRepairView(v, path);
  } catch (e) {
    if (token !== scanToken) return void refreshHistory();
    const f = failureCode(e);
    state.act = f.kind === "refused" ? { s: "refused", f } : { s: "failed", f };
  }
  render(true);
  void refreshHistory();
}

// While a repair waits for Excel: look every second, carry on by itself once Excel is gone (J2).
let excelTimer: number | undefined;
function watchExcel() {
  window.clearInterval(excelTimer);
  excelTimer = window.setInterval(() => void tickExcel(), 1000);
}

async function tickExcel() {
  const a = state.act;
  if (a.s !== "excel") {
    window.clearInterval(excelTimer);
    return;
  }
  if (a.continuing) return;
  let st: api.ExcelStatus;
  try {
    st = await api.excelStatus();
  } catch {
    return;
  }
  if (state.act !== a || st.running) return;
  window.clearInterval(excelTimer);
  a.continuing = true;
  render();
  try {
    applyRepairView(await api.continueRepair(a.v.group_id), a.path);
  } catch (e) {
    state.act = { s: "failed", f: failureCode(e) };
  }
  render(true);
  void refreshHistory();
}

async function closeExcel() {
  const a = state.act;
  if (a.s !== "excel") return;
  a.asked = "genra";
  a.error = "";
  render();
  try {
    await api.closeExcel();
  } catch (e) {
    a.error = t("excel.failed");
    a.asked = "self";
    render();
  }
}

async function loadMachine(refresh: boolean) {
  state.machineLoading = true;
  state.machineError = "";
  if (state.page === "machine") render();
  try {
    state.machine = await api.machineOverview(refresh);
  } catch (e) {
    state.machineError = String(e);
  }
  state.machineLoading = false;
  machineAt = Date.now();
  // "Tổng quan" shows a health summary and the sidebar a dot, so every page redraws.
  render();
}

/** The band rests on the computer's health, and Genra runs for days in the tray: read it again when
 * the window comes back, soon if something is wrong (the user may just have put it right). */
let machineAt = 0;
function refreshMachineOnReturn() {
  const age = Date.now() - machineAt;
  const wrong = !!state.machine && attention(state.machine.health).length > 0;
  if (machineAt && !state.machineLoading && !state.machineBusy && age > (wrong ? 20_000 : 30 * 60_000)) void loadMachine(true);
}

/** "Sửa giúp tôi" and "Tắt" share this: run, say what happened with its undo, read the machine again. */
async function machineChange(busy: string, run: () => Promise<api.RunReport>, done: string) {
  state.machineBusy = busy;
  state.machineNotice = null;
  render();
  try {
    const r = await run();
    const ok = r.outcome.type === "done";
    const changed = r.steps.some((x) => x.state === "done");
    state.machineNotice = ok
      ? { tone: "ok", text: changed ? done : tr(r.steps[0]?.detail_vi ?? r.detail_vi, r.steps[0]?.detail_en ?? r.detail_en), undo: changed ? { type: "group", id: r.group_id } : undefined }
      : { tone: "warn", text: tr(r.detail_vi, r.detail_en) };
  } catch (e) {
    state.machineNotice = { tone: "warn", text: t("machine.change.failed", { detail: why(String(e)) }), detail: String(e) };
  }
  state.machineBusy = "";
  state.machine = null;
  void refreshHistory();
  await loadMachine(true);
}

async function copyInstallId() {
  const id = state.installId;
  if (!id) return;
  try {
    await navigator.clipboard.writeText(id);
  } catch {
    const ta = document.createElement("textarea");
    ta.value = id;
    document.body.append(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  state.copied = true;
  render();
  setTimeout(() => {
    state.copied = false;
    render();
  }, 2000);
}

async function quarantine() {
  const s = state.scan;
  if (s.status !== "done") return;
  const token = scanToken;
  state.act = { s: "working", what: "quarantine" };
  render();
  try {
    const q = await api.quarantineFile(s.result.path);
    state.quick.handled.add(s.result.path);
    if (token !== scanToken) return void refreshHistory();
    state.act = { s: "quarantined", q };
  } catch (e) {
    if (token !== scanToken) return void refreshHistory();
    state.act = { s: "failed", f: failureCode(e) };
  }
  render(true);
  void refreshHistory();
}

async function doUndo(u: Undo) {
  const kind = state.history?.entries.find((e) => e.undo?.id === u.id)?.kind;
  try {
    const back = await api.undo(u);
    // The files are back as they were, so they count as found again.
    for (const p of back) state.quick.handled.delete(p);
    state.notice =
      u.type === "quarantine" && back[0]
        ? { tone: "warn", text: t("restored.text", { name: baseName(back[0]) }), restored: back[0] }
        : kind === "fix" || kind === "startup_off"
          ? { tone: "ok", text: t("done.undone.machine") }
          : { tone: "warn", text: t("done.undone") };
    if (state.page === "scan") {
      state.act = { s: "idle" };
      state.scan = { status: "idle" };
    }
    if (state.page === "machine") {
      state.machineNotice = { tone: "ok", text: t("done.undone.machine") };
      state.machine = null;
      void loadMachine(true);
    }
  } catch (e) {
    const f = failureCode(e);
    const text = f.code === "clean_changed" ? t("undo.clean_changed") : t("undo.failed", { detail: why(f.detail) });
    if (state.act.s === "repaired") state.act.error = text;
    else state.notice = { tone: "warn", text, detail: f.code === "clean_changed" ? undefined : f.detail };
  }
  if (state.act.s === "repaired") state.act.undoing = false;
  state.restoring = "";
  render();
  void refreshHistory();
}

async function startQuick(scope: ScanScope = "quick") {
  if (state.quick.running) return;
  const begin = () => {
    Object.assign(state.quick, { running: true, scope, stopping: false, folder: "", files: 0, waiting: false, defender: false, error: "" });
    render();
  };
  try {
    begin();
    if (scope === "folder") await api.scanFolders(state.custom.folders);
    else await api.quickScan(scope);
  } catch (e) {
    if (String(e) !== "busy") {
      state.quick.running = false;
      state.quick.error = String(e);
      render();
    }
  }
}

/** "Bỏ qua, đừng báo nữa": Genra leaves this exact content alone; a changed file is checked again. */
async function trust(path: string) {
  try {
    const shown = state.scan.status === "done" && state.scan.result.path === path ? state.scan.result.report.sha256 : null;
    await api.trustFile(path, shown);
    state.trusted = await api.trustedFiles();
    state.guardHits = state.guardHits.filter((h) => h.path !== path);
    state.quick.handled.add(path);
    state.notice = { tone: "ok", text: t("trust.done", { name: baseName(path) }) };
    if (state.scan.status === "done" && state.scan.result.path === path) {
      state.scan = { status: "idle" };
      state.act = { s: "idle" };
    }
  } catch (e) {
    const known = ["malware", "changed"].includes(String(e));
    state.notice = { tone: "warn", text: known ? t(`trust.${String(e)}`) : t("trust.failed", { detail: why(String(e)) }), detail: known ? undefined : String(e) };
  }
  render();
}

async function sendReport() {
  const s = state.scan;
  if (s.status !== "done") return;
  state.report.status = "sending";
  render();
  try {
    const top = topFinding(s.result);
    await api.reportFalsePositive(s.result.report.sha256, top?.rule ?? null, state.report.note.trim() || null);
    state.report = { open: false, note: "", status: "done", error: "" };
  } catch (e) {
    state.report.status = "error";
    state.report.error = String(e);
  }
  render();
}

root.addEventListener("click", (ev) => {
  const el = (ev.target as HTMLElement).closest<HTMLElement>("[data-action]");
  if (!el || (el as HTMLButtonElement).disabled) return;
  switch (el.dataset.action) {
    case "nav":
      go(el.dataset.page as Page);
      break;
    case "pick":
      void pick();
      break;
    case "reveal":
      if (el.dataset.path) void api.reveal(el.dataset.path);
      break;
    case "details":
      state.details = !state.details;
      render();
      break;
    case "clean":
      void clean();
      break;
    case "quarantine":
      void quarantine();
      break;
    case "compose":
      state.compose = { open: true, copied: false, text: t(el.dataset.sure === undefined ? "message.ask" : "message.body", { name: el.dataset.name ?? "", threat: threatWords(el.dataset.family ?? "") }) };
      render();
      root.querySelector<HTMLElement>("#compose-text")?.focus();
      break;
    case "compose-copy":
      void copyText(state.compose.text).then((ok) => {
        state.compose.copied = ok;
        render();
        root.querySelector<HTMLElement>('[data-fid="compose-copy"]')?.focus();
      });
      break;
    case "compose-close":
      state.compose = { open: false, text: "", copied: false };
      render();
      root.querySelector<HTMLElement>('[data-fid="compose"]')?.focus();
      break;
    case "undo-repair":
      if (state.act.s === "repaired") {
        state.act.undoing = true;
        render();
        void doUndo({ type: "group", id: state.act.done.group_id });
      }
      break;
    case "undo": {
      const u = { type: el.dataset.type as "quarantine" | "group", id: el.dataset.id ?? "" } as Undo;
      void withPending(`undo:${u.id}`, () => doUndo(u));
      break;
    }
    case "welcome-ok":
      state.welcome = false;
      store("genra.welcome", "read");
      render();
      break;
    case "restore-ask":
      state.restoring = el.dataset.id ?? "";
      render();
      root.querySelector<HTMLElement>('[data-fid="restore-no"]')?.focus();
      break;
    case "restore-no":
      state.restoring = "";
      render();
      break;
    case "quick":
      void startQuick();
      break;
    case "custom-open":
      state.custom.open = true;
      render();
      break;
    case "custom-close":
      state.custom.open = false;
      render();
      break;
    case "custom-add":
      withPending("pick-folders", () => api.pickFolders()).then(
        (picked) => {
          for (const f of picked) if (!state.custom.folders.includes(f)) state.custom.folders.push(f);
          render();
        },
        () => render(),
      );
      break;
    case "custom-remove":
      state.custom.folders = state.custom.folders.filter((f) => f !== el.dataset.path);
      render();
      break;
    case "custom-start":
      state.custom.open = false;
      void startQuick(state.custom.full ? "full" : "folder");
      break;
    case "stop-scan":
      state.quick.stopping = true;
      render();
      void api.stopScan();
      break;
    case "close-excel":
      void closeExcel();
      break;
    case "excel-cancel":
      // Nothing has changed yet, so there is nothing to put back; the file's own screen returns.
      if (state.act.s === "excel" && !state.act.continuing) {
        state.act = { s: "idle" };
        render(true);
      }
      break;
    case "excel-self":
      if (state.act.s === "excel") {
        state.act.asked = "self";
        render();
      }
      break;
    case "fix": {
      const fix = el.dataset.fix ?? "";
      void machineChange(fix, () => api.fixHealth(fix), t("machine.fix.done"));
      break;
    }
    case "startup-off": {
      const id = el.dataset.id ?? "";
      const item = state.machine?.startup.find((x) => x.id === id);
      void machineChange(id, () => api.disableStartup(id), t("machine.off.done", { name: item?.name ?? "" }));
      break;
    }
    case "startup-all":
      state.startupAll = !state.startupAll;
      render();
      break;
    case "copy-id":
      void copyInstallId();
      break;
    case "update-later":
      state.updateDialog = false;
      render();
      break;
    case "update-dismiss":
      if (state.update) store("genra.update.dismissed", state.update.version);
      state.updateDialog = false;
      render();
      break;
    case "goto-update":
      state.page = "settings";
      render(true);
      break;
    case "install-update":
      state.updating = "busy";
      render();
      api.installUpdate().catch(() => {
        state.updating = "error";
        render();
      });
      break;
    case "band-clean": {
      const first = remainingHits()[0];
      if (first) {
        showResult(first);
        render(true);
        void clean();
      }
      break;
    }
    case "band-look": {
      const first = remainingHits()[0];
      if (first) {
        showResult(first);
        render(true);
      }
      break;
    }
    case "hit-open": {
      const hit = remainingHits().find((h) => h.path === el.dataset.path);
      if (hit) {
        showResult(hit);
        render(true);
      }
      break;
    }
    case "hit-recheck": {
      const path = el.dataset.path ?? "";
      withPending(`recheck:${path}`, () => api.recheckHit(el.dataset.entry ?? "", path))
        .then(() => scanPath(path))
        .catch((e) => {
          state.scan = { status: "error", code: "other", detail: String(e) };
          state.page = "scan";
          render(true);
        });
      break;
    }
    case "later-open":
      void openFiles(state.later.splice(0));
      break;
    case "list-all":
      state.opened.all = !state.opened.all;
      render();
      break;
    case "hits-all":
      state.hitsAll = !state.hitsAll;
      render();
      break;
    case "unchecked-all":
      state.uncheckedAll = !state.uncheckedAll;
      render();
      break;
    case "history-all":
      state.historyAll = !state.historyAll;
      render();
      break;
    case "link":
      void api.openLink(el.dataset.which as "privacy" | "terms" | "source");
      break;
    case "trust":
      void withPending("trust", () => trust(el.dataset.path ?? ""));
      break;
    case "check-path":
      go("scan");
      void scanPath(el.dataset.path ?? "");
      break;
    case "untrust":
      void withPending(`untrust:${el.dataset.sha}`, async () => {
        state.trusted = await api.untrustFile(el.dataset.sha ?? "");
      });
      break;
    case "report-open":
      state.report.open = !state.report.open;
      render();
      if (state.report.open) root.querySelector<HTMLElement>("#report-note")?.focus();
      break;
    case "report-cancel":
      state.report = { open: false, note: "", status: "idle", error: "" };
      render();
      root.querySelector<HTMLElement>('[data-fid="report-open"]')?.focus();
      break;
    case "report-send":
      void sendReport();
      break;
  }
});

root.addEventListener("input", (ev) => {
  const el = ev.target as HTMLTextAreaElement;
  if (el.id === "report-note") state.report.note = el.value;
  if (el.id === "compose-text") {
    state.compose.text = el.value;
    state.compose.copied = false;
  }
});

// Esc on the update dialog is "Để sau" (asks again next launch), never the quiet ×.
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape" && state.updateDialog && state.updating !== "busy") {
    state.updateDialog = false;
    render();
  }
});

root.addEventListener("change", (ev) => {
  const el = ev.target as HTMLInputElement;
  if (el.name === "theme") {
    state.theme = el.value as Theme;
    store("genra.theme", state.theme);
    applyTheme();
  } else if (el.name === "lang") {
    setLang(el.value as Lang);
    store("genra.lang", el.value);
    render();
    void api.shellMenu(getLang()).then((m) => (state.shellMenu = m), () => {});
  } else if (el.name === "guard") {
    void withPending("guard", () => api.setGuard(el.checked)).then(
      (g) => {
        state.guard = g;
        render();
      },
      () => render(),
    );
  } else if (el.name === "online_lookup") {
    void withPending("online-lookup", () => api.setOnlineLookup(el.checked)).then(
      (o) => {
        state.onlineLookup = o;
        render();
      },
      () => render(),
    );
  } else if (el.name === "autostart") {
    void withPending("autostart", () => api.setAutostart(el.checked)).then(
      (a) => {
        state.autostart = a;
        render();
      },
      () => render(),
    );
  } else if (el.name === "shell_menu") {
    void withPending("shell-menu", () => api.setShellMenu(el.checked, getLang())).then(
      (m) => {
        state.shellMenu = m;
        render();
      },
      () => render(),
    );
  } else if (el.name === "custom_full") {
    state.custom.full = el.checked;
    render();
  } else if (el.name === "send_hashes") {
    void withPending("send-hashes", () => api.setSendHashes(el.checked)).then(
      (s) => {
        state.settings = s;
        render();
      },
      () => render(),
    );
  }
});

window.addEventListener("focus", refreshMachineOnReturn);

// ---------- start

async function start() {
  const savedTheme = store("genra.theme");
  if (savedTheme === "light" || savedTheme === "dark" || savedTheme === "system") state.theme = savedTheme;
  applyTheme();
  setLang(store("genra.lang") === "en" ? "en" : "vi");
  render();

  await api.onProgress((p) => {
    Object.assign(state.quick, { running: true, folder: p.folder, files: p.files, waiting: p.phase === "waiting", defender: p.phase === "defender" });
    if (state.page === "overview") render();
  });
  await api.onQuickDone((r) => {
    // Dealt with before this scan ended: not to come back when the list of handled files starts over.
    state.guardHits = state.guardHits.filter((h) => !state.quick.handled.has(h.path));
    Object.assign(state.quick, { running: false, stopping: false, waiting: false, defender: false, result: r, handled: new Set<string>() });
    // The band reads the new history entry (folder and stopped scans keep older findings).
    void refreshHistory();
  });
  await api.onRulesChanged(() => void refreshRules());
  await api.onRepairProgress((p) => {
    state.repairProgress = p;
    if (state.page === "scan" && (state.act.s === "working" || state.act.s === "excel")) render();
  });
  await api.onOpened(() => void takeOpened());
  await api.onGuardStatus((g) => {
    state.guard = g;
    render();
  });
  await api.onGuardHit((r) => {
    state.guardHits = [r, ...state.guardHits.filter((h) => h.path !== r.path)];
    state.quick.handled.delete(r.path);
    void refreshHistory();
    render();
  });
  // Mock 7: the guard moved a sure find aside itself; "Lấy lại" is in the history below.
  await api.onGuardBlocked((b) => {
    state.notice = { tone: "ok", text: t("guard.blocked", { name: b.name, place: b.place }) };
    void refreshHistory();
    render();
  });
  await api.onLook((path) => {
    const waiting = remainingHits();
    const hit = path ? waiting.find((h) => h.path === path) : waiting[0];
    if (hit) {
      showResult(hit);
      render(true);
    } else go("overview");
  });
  await api.onGuardUsb((u) => {
    state.guardUsb = u;
    render();
  });
  await api.onDropped((paths) => {
    state.dragOver = false;
    if (paths.length) void openFiles(paths);
    else render();
  });

  // The window draws at once; each part fills in when its own read answers (no page-wide wait).
  render();
  const fill = <T,>(p: Promise<T>, set: (v: T) => void) =>
    p.then(set, () => {}).finally(() => render());
  void fill(api.rulesInfo(), (rules) => {
    state.rules = rules;
    state.loaded.rules = true;
  });
  void fill(getVersion(), (v) => (state.appVersion = v));
  void fill(api.getSettings(), (settings) => {
    state.settings = settings;
    state.loaded.settings = true;
  });
  void fill(api.installId(), (id) => (state.installId = id));
  void fill(api.trustedFiles(), (l) => (state.trusted = l));
  // The Explorer entry follows the setting, labelled in the window's language (Windows only).
  void fill(api.shellMenu(getLang()), (m) => (state.shellMenu = m));
  void fill(api.guardStatus(), (g) => (state.guard = state.guard ?? g));
  void fill(api.autostart(), (a) => (state.autostart = a));
  void fill(api.onlineLookup(), (o) => (state.onlineLookup = o));
  const hist = await api.history().catch(() => ({ entries: [], other_quarantine: [] }) as api.HistoryView);
  state.history = hist;
  state.loaded.history = true;
  // Shown until it is read, also when the first start was cut short; never to someone who updates.
  if (!hist.entries.length && !store("genra.welcome")) store("genra.welcome", "unread");
  state.welcome = store("genra.welcome") === "unread";
  render();
  // "Máy của bạn" takes seconds on Windows (PowerShell): read it in the background soon after
  // start, so the tab is usually ready when opened.
  setTimeout(() => {
    if (!state.machine && !state.machineLoading) void loadMachine(false);
  }, 1500);
  // Updates come from signed GitHub releases; a failed check (offline, no release yet) stays silent.
  api
    .checkUpdate()
    .then((u) => {
      state.update = u;
      if (!u) return;
      // × on this version keeps it quiet; a newer version asks again.
      state.updateDialog = store("genra.update.dismissed") !== u.version;
      render();
      if (state.updateDialog) root.querySelector<HTMLElement>('[data-fid="upd-install"]')?.focus();
    })
    .catch(() => {});

  const launched = await takeOpened();
  // J7: the first quick scan runs by itself; after that it is one press on Tổng quan.
  if (!launched && !hist.entries.some((e) => e.kind === "quick_scan")) void startQuick();

  // Hover feedback only; the drop itself arrives as "dropped" after Rust has allowed the paths.
  await getCurrentWebview().onDragDropEvent((e) => {
    const p = e.payload;
    if (p.type === "enter" || p.type === "over") {
      if (!state.dragOver) {
        state.dragOver = true;
        render();
      }
    } else if (p.type === "leave") {
      state.dragOver = false;
      render();
    }
  });
  // Relative times in the sidebar ("10 phút trước") stay current.
  setInterval(() => render(), 60_000);
}

void start();
