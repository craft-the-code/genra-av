// A failure in words a person can act on. Rust and the system answer in English with error numbers; that
// text stays available under "Chi tiết kỹ thuật" (test/errors.test.ts).

// The numbers matter more than the words: Windows answers in its own display language.
const REASONS: [string, RegExp][] = [
  ["changed", /changed since|has changed|file changed/i],
  ["offline", /error sending request|dns error|failed to lookup|connection (refused|reset|closed)|timed out|network is/i],
  ["in_use", /being used by another process|has locked a portion|sharing violation|resource busy|os error (32|33)\)/i],
  ["denied", /permission denied|access is denied|operation not permitted|(?<!input\/output error \()os error (5|13)\)/i],
  ["read_only", /write.protected|read-only file system|os error (19|30)\)/i],
  ["full", /not enough space|no space left|os error (28|112)\)/i],
  ["gone", /no such file|cannot find the (file|path)|not a regular file|device is not ready|os error [23]\)/i],
];

/** The kind of failure, for the text `why.<kind>`; `other` when nothing useful can be said. */
export function reason(detail: string): string {
  return REASONS.find(([, re]) => re.test(detail))?.[0] ?? "other";
}
