// What the window may conclude, apart from how it is drawn, so it can be tested (test/verdict.test.ts).
// One rule above all: "Máy an toàn" is said only when nothing speaks against it.
import type { Entry, HealthItem, RepairDone, ScanResult } from "./api";

export type ScanScope = "quick" | "full" | "folder";

/** The scope a history entry was scanned with (older entries are quick scans). */
export function entryScope(e: Pick<Entry, "path" | "name">): ScanScope {
  return e.path ? "folder" : e.name === "full" ? "full" : "quick";
}

type Health = Pick<HealthItem, "status" | "fix">;

/** Health items to look at, whether Genra has a button for them or not. */
export const attention = <T extends Health>(health: T[]): T[] => health.filter((h) => h.status === "warn" || h.status === "bad");

export type Conclusion =
  /** No scan yet. */
  | "never"
  /** The last scan was stopped: it saw only part of the computer. */
  | "stopped"
  /** It ran to the end and met no file of a kind Genra checks. */
  | "saw_nothing"
  /** Something on the computer itself is wrong (Defender is off). */
  | "health"
  /** Nothing found, but some files or folders could not be checked. */
  | "unchecked"
  /** Nothing found in the folders picked, which says nothing about the rest of the computer. */
  | "folder_clear"
  /** Nothing found; the computer's health is not known (yet), or has something to look at. */
  | "scan_clear"
  | "safe";

/** What the last scan and the computer's health add up to, when no file waits for the user. `health`
 * is null until it has been read. */
export function conclude(last: Pick<Entry, "path" | "name" | "files" | "stopped" | "unchecked"> | undefined, health: Health[] | null): Conclusion {
  if (!last) return "never";
  if (last.stopped) return "stopped";
  if (health?.some((h) => h.status === "bad")) return "health";
  if (last.unchecked) return "unchecked";
  if (!last.files) return "saw_nothing";
  if (entryScope(last) === "folder") return "folder_clear";
  return health?.length && health.every((h) => h.status === "ok") ? "safe" : "scan_clear";
}

/** Malware Genra is sure of: the only thing shown in red, cleaned without a look at the plan first, and
 * worth telling the sender about. A match on public lists alone is not (ADR 0004). */
export const isSure = (r: { hash_only: boolean; report: Pick<ScanResult["report"], "verdict"> }): boolean => r.report.verdict === "malware" && !r.hash_only;

/** Sure malware first; otherwise in the order found. */
export const worstFirst = <T extends Parameters<typeof isSure>[0]>(hits: T[]): T[] => [...hits.filter(isSure), ...hits.filter((h) => !isSure(h))];

/** Taking a file back from quarantine is one press, except when it is malware, or nothing says it is not. */
export const asksBeforeRestore = (verdict: Entry["verdict"] | null): boolean => verdict !== "suspicious";

/** What a finished repair did with the file itself: a clean copy in its place, or moved away whole. */
export function repairKind(d: Pick<RepairDone, "cleaned" | "xlstart" | "machine">): "cleaned" | "moved" | "left" {
  if (d.cleaned.length || d.xlstart.length) return "cleaned";
  return d.machine.moved ? "moved" : "left";
}
