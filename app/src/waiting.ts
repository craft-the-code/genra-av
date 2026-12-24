// Which files still wait for the user (test/waiting.test.ts): the band, the list, "Còn n tệp" and the
// tray's dot all count these. The history says what was found and what was done, so the answer is the
// same after a restart; a file is forgotten only when something was done about it, or it is gone.
import type { Entry, HistoryView, ScanResult, Severity } from "./api";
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

/** `live`: results of this session by path, with when they were found. `done`: paths dealt with in this
 * session and when, until the history says so too. Times are Unix seconds. */
export function waitingFiles(
  history: HistoryView | null,
  live: ReadonlyMap<string, { result: ScanResult; at: number }>,
  done: ReadonlyMap<string, number>,
  family: (r: ScanResult) => string,
): Waiting[] {
  const entries = history?.entries ?? [];
  const missing = new Set(history?.missing ?? []);
  const settled = new Map(done);
  const settle = (path: string | undefined, at: number) => path && settled.set(path, Math.max(at, settled.get(path) ?? 0));
  for (const e of entries) {
    if (e.kind === "repair" && !e.undone) for (const p of e.sources ?? []) settle(p, e.at);
    if (e.kind === "quarantine" && !e.undone) settle(e.path, e.at);
    if (e.kind === "check" && !e.verdict && !e.unchecked) settle(e.path, e.at);
  }

  const found = new Map<string, Waiting & { at: number }>();
  const add = (w: Waiting, at: number) => {
    if (missing.has(w.path) || (settled.get(w.path) ?? -1) >= at) return;
    const known = found.get(w.path);
    if (!known || at > known.at) found.set(w.path, { ...w, at });
  };
  // A file changed or met while a scan ran is judged from the scan's start.
  const since = (e: Entry) => e.started ?? e.at;
  // Newest first. A complete scan replaces what an earlier one of the same places found.
  let quick = false;
  let full = false;
  for (const e of entries) {
    if (e.kind === "check" && e.verdict && e.path && !e.settled) {
      add({ path: e.path, name: e.name, sure: e.verdict === "malware", hash_only: false, family: e.family ?? "", entry: e.id }, e.at);
    }
    // Moved aside, then taken back: it is where it was, as it was.
    if (e.kind === "quarantine" && e.undone && e.verdict && e.path && !e.settled) {
      add({ path: e.path, name: e.name, sure: e.verdict === "malware", hash_only: false, family: e.family ?? "", entry: e.id }, e.at);
    }
    if (e.kind !== "quick_scan") continue;
    const scope = entryScope(e);
    if (scope === "folder" || !(full || (scope === "quick" && quick))) {
      for (const i of e.items ?? []) {
        if (!i.settled) add({ path: i.path, name: i.name, sure: sureItem(i.verdict, i.hash_only), hash_only: i.hash_only, family: i.family ?? "", entry: e.id }, since(e));
      }
    }
    if (!e.stopped && !e.unchecked) {
      full ||= scope === "full";
      quick ||= scope === "quick";
    }
  }
  for (const [path, { result, at }] of live) {
    const known = found.get(path);
    if (known && known.at > at) continue;
    add({ path, name: result.name, sure: isSure(result), hash_only: result.hash_only, family: family(result), entry: known?.entry ?? "", result }, at);
    const now = found.get(path);
    if (now && !now.result) found.set(path, { ...now, result });
  }
  const all = [...found.values()];
  return [...all.filter((w) => w.sure), ...all.filter((w) => !w.sure)].map(({ at: _, ...w }) => w);
}

const sureItem = (v: Severity | undefined, hashOnly: boolean) => v === "malware" && !hashOnly;
