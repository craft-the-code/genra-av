import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { reason } from "../src/errors.ts";

test("system errors, on Windows and macOS, become something to act on", () => {
  const cases: Record<string, string> = {
    "read: The process cannot access the file because it is being used by another process. (os error 32)": "in_use",
    "read: Access is denied. (os error 5)": "denied",
    "read: Quyền truy nhập bị từ chối. (os error 5)": "denied",
    "reading /x: Permission denied (os error 13)": "denied",
    "Operation not permitted (os error 1)": "denied",
    "The system cannot find the file specified. (os error 2)": "gone",
    "No such file or directory (os error 2)": "gone",
    "There is not enough space on the disk. (os error 112)": "full",
    "The media is write protected. (os error 19)": "read_only",
    "the file changed since it was found": "changed",
    "error sending request for url (https://genra-api.craftthecode.dev/v1/report)": "offline",
    "Input/output error (os error 5)": "other",
    "": "other",
  };
  for (const [detail, want] of Object.entries(cases)) assert.equal(reason(detail), want, detail);
});

test("every reason has a sentence in both languages", () => {
  const code = readFileSync(new URL("../src/errors.ts", import.meta.url), "utf8");
  const kinds = [...code.matchAll(/^ {2}\["(\w+)",/gm)].map((m) => m[1]).concat("other");
  assert.equal(kinds.length, 8);
  for (const lang of ["vi", "en"]) {
    const texts = JSON.parse(readFileSync(new URL(`../src/i18n/${lang}.json`, import.meta.url), "utf8"));
    for (const k of kinds) assert.ok(texts[`why.${k}`], `${lang} why.${k}`);
  }
});
