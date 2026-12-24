import assert from "node:assert/strict";
import { test } from "node:test";
import { waitingFiles } from "../src/waiting.ts";

let n = 0;
const e = (kind: string, at: number, more = {}) => ({ id: `e${n++}`, kind, at, name: "", undone: false, can_undo: false, ...more }) as never;
const item = (path: string, verdict = "malware") => ({ path, name: path, verdict, hash_only: false });
const names = (entries: never[], opts: { missing?: string[]; live?: [string, number][]; done?: [string, number][] } = {}) => {
  const live = new Map((opts.live ?? []).map(([path, at]) => [path, { at, result: { path, name: path, hash_only: false, report: { verdict: "malware" } } as never }]));
  return waitingFiles({ entries, other_quarantine: [], missing: opts.missing ?? [] }, live, new Map(opts.done), () => "").map((w) => w.path);
};

test("what the guard or a single check found still waits after a restart", () => {
  assert.deepEqual(names([e("quick_scan", 20, { files: 9 }), e("check", 10, { path: "a.exe", verdict: "suspicious" })]), ["a.exe"]);
});

test("a find waits at once, before the history has it", () => {
  assert.deepEqual(names([], { live: [["b.xls", 5]] }), ["b.xls"]);
});

test("cleaned, moved aside, checked clean or ignored: no longer waiting", () => {
  const found = e("check", 10, { path: "a", verdict: "malware" });
  assert.deepEqual(names([e("quarantine", 11, { path: "a" }), found]), []);
  assert.deepEqual(names([e("repair", 11, { path: "a-clean", sources: ["x", "a"] }), found]), []);
  assert.deepEqual(names([e("check", 11, { path: "a" }), found]), []);
  assert.deepEqual(names([found], { done: [["a", 11]] }), []);
  assert.deepEqual(names([e("check", 10, { path: "a", verdict: "suspicious", ignored: ["a"] })]), []);
  assert.deepEqual(names([e("check", 11, { path: "a", unchecked: 1 }), found]), ["a"], "only partly checked says nothing");
});

test("everything a repair took away stops waiting, a file it had to leave does not", () => {
  const scan = e("quick_scan", 10, { items: [item("a.xls"), item("XLSTART/p.xls"), item("worm.exe")] });
  assert.deepEqual(names([e("repair", 12, { sources: ["a.xls", "XLSTART/p.xls"] }), scan]), ["worm.exe"]);
});

test("taken back, by either undo, waits again", () => {
  assert.deepEqual(names([e("repair", 12, { sources: ["a"], undone: true }), e("check", 10, { path: "a", verdict: "malware" })]), ["a"]);
  assert.deepEqual(names([e("quarantine", 12, { path: "b", verdict: "malware", undone: true })]), ["b"]);
});

test("undoing a repair brings back all it took, whatever later scans said", () => {
  const undone = e("repair", 20, { path: "a", sources: ["a", "b", "XLSTART/p"], verdict: "malware", undone: true, ignored: ["b"] });
  assert.deepEqual(names([e("quick_scan", 40), undone, e("quick_scan", 10, { items: [item("a")] })]), ["a", "XLSTART/p"]);
});

test("a clean check of the clean copy says nothing once the repair is undone", () => {
  const undone = e("repair", 20, { sources: ["a"], verdict: "malware", undone: true, undone_at: 30 });
  assert.deepEqual(names([e("check", 25, { path: "a" }), undone]), ["a"]);
});

test("a repair recorded by an older version still counts", () => {
  assert.deepEqual(names([e("repair", 12, { path: "a" }), e("check", 10, { path: "a", verdict: "malware" })]), []);
});

test("a clean check during a scan does not hide what that scan found", () => {
  const scan = e("quick_scan", 50, { started: 10, items: [item("a")] });
  assert.deepEqual(names([scan, e("check", 20, { path: "a" })]), ["a"]);
  assert.deepEqual(names([e("check", 60, { path: "a" }), scan]), []);
});

test("a file the user deleted does not wait", () => {
  assert.deepEqual(names([e("check", 10, { path: "a", verdict: "malware" })], { missing: ["a"], live: [["a", 10]] }), []);
});

test("dealt with while a scan ran: not back when the scan ends", () => {
  const scan = e("quick_scan", 50, { started: 10, items: [item("a")] });
  assert.deepEqual(names([scan, e("quarantine", 30, { path: "a" })], { live: [["a", 10]], done: [["a", 30]] }), []);
  assert.deepEqual(names([e("check", 60, { path: "a", verdict: "malware" }), scan, e("quarantine", 30, { path: "a" })]), ["a"], "it arrived again later");
});

test("only a complete scan of the same places replaces an earlier one", () => {
  const old = e("quick_scan", 10, { items: [item("a")] });
  const inFolder = e("quick_scan", 9, { path: "/D", items: [item("d")] });
  assert.deepEqual(names([e("quick_scan", 20, {}), old, inFolder]), ["d"]);
  assert.deepEqual(names([e("quick_scan", 20, { name: "full" }), old]), []);
  assert.deepEqual(names([e("quick_scan", 20, { stopped: true }), old]), ["a"]);
  assert.deepEqual(names([e("quick_scan", 20, { unchecked: 2 }), old]), ["a"]);
  assert.deepEqual(names([e("quick_scan", 20, {}), e("quick_scan", 10, { name: "full", items: [item("deep")] })]), ["deep"]);
});

test("sure malware comes first", () => {
  assert.deepEqual(names([e("quick_scan", 10, { items: [item("s", "suspicious"), item("m")] })]), ["m", "s"]);
});
