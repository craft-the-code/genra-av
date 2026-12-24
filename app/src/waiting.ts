// Which files still wait for the user (test/waiting.test.ts): the band, the list, "Còn n tệp" and the
// tray's dot all count these. The history says what was found and what was done, so the answer is the
// same after a restart; a file is forgotten only when something was done about it, or it is gone.
import type { HistoryView, ScanResult, Severity } from "./api";
import { entryScope, isSure } from "./verdict.ts";

export interface Waiting {
  path: string;
  name: string;
  sure: boolean;
  hash_only: boolean;
  family: string;
  /** The history entry that found it; checking it again needs one. */
  entry: string;
  /** The full result, when it was found in this session. */
  result?: ScanResult;
}

/** `live`: results of this session by path, with when they were found (a scan: began, and ended). `done`: paths dealt with in this
 * session and when, until the history says so too. Times are Unix seconds. */
export function waitingFiles(
  history: HistoryView | null,
  live: ReadonlyMap<string, { result: ScanResult; at: number; until?: number }>,
  done: ReadonlyMap<string, number>,
  family: (r: ScanResult) => string,
): Waiting[] {
  const entries = history?.entries ?? [];
  const missing = new Set(history?.missing ?? []);
  const settled = new Map(done);
  const settle = (path: string | undefined, at: number) => path && settled.set(path, Math.max(at, settled.get(path) ?? 0));
  const clean = new Map<string, number>();
  for (const e of entries) {
    // Older versions kept only where the clean copy is, mostly the same place.
    if (e.kind === "repair" && !e.undone && !e.left) settle(e.path, e.at);
    if (e.kind === "repair" && !e.undone) for (const p of e.sources ?? []) settle(p, e.at);
    if (e.kind === "quarantine" && !e.undone) settle(e.path, e.at);
    if (e.kind === "check" && !e.verdict && !e.unchecked && e.path) clean.set(e.path, Math.max(e.at, clean.get(e.path) ?? 0));
  }

  const found = new Map<string, Waiting & { at: number }>();
  // What a scan found somewhere between `at` and `until`: something done since it began settles it, but
  // a clean check in between may have come before the file turned bad, so that has to be newer.
  const add = (w: Waiting, at: number, until = at) => {
    if (missing.has(w.path) || (settled.get(w.path) ?? -1) >= at || (clean.get(w.path) ?? -1) >= until) return;
    const known = found.get(w.path);
    if (!known || at > known.at) found.set(w.path, { ...w, at });
  };
  // Newest first. A complete scan replaces what an earlier one of the same places found.
  let quick = false;
  let full = false;
  for (const e of entries) {
    // Found by a check, or back where it was after an undo.
    const back = (e.kind === "quarantine" || e.kind === "repair") && e.undone;
    if (e.verdict && (e.kind === "check" || back)) {
      for (const path of new Set(e.sources?.length ? e.sources : e.path ? [e.path] : [])) {
        if (e.ignored?.includes(path)) continue;
        add({ path, name: path.split(/[\\/]/).pop() || e.name, sure: e.verdict === "malware", hash_only: false, family: e.family ?? "", entry: e.id }, e.undone_at ?? e.at);
      }
    }
    if (e.kind !== "quick_scan") continue;
    const scope = entryScope(e);
    if (scope === "folder" || !(full || (scope === "quick" && quick))) {
      for (const i of e.items ?? []) {
        if (!e.ignored?.includes(i.path)) add({ path: i.path, name: i.name, sure: sureItem(i.verdict, i.hash_only), hash_only: i.hash_only, family: i.family ?? "", entry: e.id }, e.started ?? e.at, e.at);
      }
    }
    if (!e.stopped && !e.unchecked) {
      full ||= scope === "full";
      quick ||= scope === "quick";
    }
  }
  for (const [path, { result, at, until }] of live) {
    const known = found.get(path);
    if (known && known.at > at) continue;
    add({ path, name: result.name, sure: isSure(result), hash_only: result.hash_only, family: family(result), entry: known?.entry ?? "", result }, at, until);
    const now = found.get(path);
    if (now && !now.result) found.set(path, { ...now, result });
  }
  const all = [...found.values()];
  return [...all.filter((w) => w.sure), ...all.filter((w) => !w.sure)].map(({ at: _, ...w }) => w);
}

const sureItem = (v: Severity | undefined, hashOnly: boolean) => v === "malware" && !hashOnly;
