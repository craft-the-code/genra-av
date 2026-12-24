import assert from "node:assert/strict";
import { test } from "node:test";
import { asksBeforeRestore, attention, conclude, isSure, repairKind, worstFirst } from "../src/verdict.ts";

const scan = { name: "", files: 5210 };
const ok = { status: "ok" as const, fix: null };
const off = { status: "bad" as const, fix: null };
const old = { status: "warn" as const, fix: null };

test("the computer is called safe only when nothing speaks against it", () => {
  assert.equal(conclude(scan, [ok, ok]), "safe");
  assert.equal(conclude({ ...scan, name: "full" }, [ok]), "safe");
});

test("Defender switched off is never under a green band", () => {
  assert.equal(conclude(scan, [ok, off]), "health");
  assert.equal(conclude({ ...scan, path: "/x" }, [off]), "health");
});

test("health not read yet, or with something to look at, is not 'safe'", () => {
  assert.equal(conclude(scan, null), "scan_clear");
  assert.equal(conclude(scan, [ok, old]), "scan_clear");
  assert.equal(conclude(scan, [ok, { status: "unknown", fix: null }]), "scan_clear");
});

test("what a scan could not check, or did not cover, is said", () => {
  assert.equal(conclude({ ...scan, unchecked: 12 }, [ok]), "unchecked");
  assert.equal(conclude({ ...scan, files: 0, unchecked: 1 }, [ok]), "unchecked");
  assert.equal(conclude({ ...scan, files: 0 }, [ok]), "saw_nothing");
  assert.equal(conclude({ ...scan, stopped: true }, [ok]), "stopped");
  assert.equal(conclude({ ...scan, path: "/Users/an/Viec" }, [ok]), "folder_clear");
  assert.equal(conclude(undefined, [ok]), "never");
});

test("an item without a one-press fix still needs a look", () => {
  assert.deepEqual(attention([ok, off, old]), [off, old]);
});

const hit = (name: string, verdict: "malware" | "suspicious", hash_only = false) => ({ name, hash_only, report: { verdict } });

test("only sure malware is red, and it comes first", () => {
  const hits = [hit("a.xlsm", "suspicious"), hit("feed.exe", "malware", true), hit("worm.xls", "malware")];
  assert.deepEqual(hits.map(isSure), [false, false, true]);
  assert.deepEqual(worstFirst(hits).map((h) => h.name), ["worm.xls", "a.xlsm", "feed.exe"]);
});

test("taking malware back asks once more, a suspicious file does not", () => {
  assert.equal(asksBeforeRestore("suspicious"), false);
  assert.equal(asksBeforeRestore("malware"), true);
  assert.equal(asksBeforeRestore(undefined), true, "moved aside before the verdict was kept");
});

test("a file moved to quarantine is not called cleaned", () => {
  const machine = { moved: 0, stopped: 0, startup: 0, unlocked: 0, shown: 0, left: 0 };
  const copy = { name: "a.xls", original_path: "a", clean_name: "a.xls", clean_path: "a", renamed: false, removed: [] };
  assert.equal(repairKind({ cleaned: [copy], xlstart: [], machine }), "cleaned");
  assert.equal(repairKind({ cleaned: [], xlstart: ["PERSONAL.xls"], machine }), "cleaned");
  assert.equal(repairKind({ cleaned: [], xlstart: [], machine: { ...machine, moved: 1 } }), "moved");
  assert.equal(repairKind({ cleaned: [], xlstart: [], machine: { ...machine, left: 1 } }), "left");
});
