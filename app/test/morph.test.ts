import assert from "node:assert/strict";
import { test } from "node:test";
import { morphChildren } from "../src/morph.ts";

// As much of a document as the drawing uses, so the test needs no browser.
class N {
  childNodes: N[] = [];
  parent: N | null = null;
  attrs = new Map<string, string>();
  checked = false;
  nodeType: number;
  nodeName: string;
  nodeValue: string | null;
  constructor(name: string, value: string | null = null) {
    this.nodeType = name === "#text" ? 3 : 1;
    this.nodeName = name;
    this.nodeValue = value;
  }
  get firstChild() { return this.childNodes[0] ?? null; }
  get nextSibling(): N | null { const s = this.parent!.childNodes; return s[s.indexOf(this) + 1] ?? null; }
  removeChild(c: N) { this.childNodes.splice(this.childNodes.indexOf(c), 1); c.parent = null; }
  insertBefore(c: N, before: N | null) {
    c.parent?.removeChild(c);
    this.childNodes.splice(before ? this.childNodes.indexOf(before) : this.childNodes.length, 0, c);
    c.parent = this;
  }
  getAttributeNames() { return [...this.attrs.keys()]; }
  getAttribute(k: string) { return this.attrs.get(k) ?? null; }
  hasAttribute(k: string) { return this.attrs.has(k); }
  setAttribute(k: string, v: string) { this.attrs.set(k, v); }
  removeAttribute(k: string) { this.attrs.delete(k); }
  toString(): string {
    if (this.nodeType === 3) return this.nodeValue ?? "";
    return `<${this.nodeName}${[...this.attrs].map(([k, v]) => ` ${k}=${v}`).join("")}>${this.childNodes.join("")}</>`;
  }
}
const h = (name: string, attrs: Record<string, string> = {}, ...kids: (N | string)[]) => {
  const n = new N(name);
  for (const [k, v] of Object.entries(attrs)) n.attrs.set(k, v);
  for (const k of kids) n.insertBefore(typeof k === "string" ? new N("#text", k) : k, null);
  return n;
};
const draw = (from: N, to: N) => {
  const want = String(to);
  morphChildren(from as unknown as Node, to as unknown as Node);
  assert.equal(String(from), want);
};
const btn = (action: string, label: string) => h("BUTTON", { "data-action": action }, label);

test("progress leaves the button being pressed, and the spinner, in place", () => {
  const band = (n: string) => h("DIV", {}, h("DIV", { class: "spinner" }), h("P", {}, n), btn("stop-scan", "Dừng"));
  const page = band("đã xem 7 tệp");
  const [spinner, , stop] = page.childNodes;
  for (let i = 8; i < 30; i++) draw(page, band(`đã xem ${i} tệp`));
  assert.equal(page.childNodes[0], spinner);
  assert.equal(page.childNodes[2], stop);
});

test("a button that does something else is a new button", () => {
  const page = h("DIV", {}, btn("stop-scan", "Dừng"));
  const stop = page.childNodes[0];
  draw(page, h("DIV", {}, btn("quick", "Quét nhanh máy")));
  assert.notEqual(page.childNodes[0], stop);
});

test("something added or removed above keeps what is below", () => {
  const page = h("DIV", {}, h("P", {}, "a"), btn("clean", "Dọn"), btn("details", "Chi tiết"));
  const details = page.childNodes[2];
  draw(page, h("DIV", {}, h("P", {}, "a"), h("SECTION", {}, "mới"), btn("clean", "Dọn"), btn("details", "Ẩn")));
  assert.equal(page.childNodes[3], details);
  draw(page, h("DIV", {}, btn("details", "Chi tiết")));
  assert.equal(page.childNodes[0], details);
  draw(page, h("DIV", {}));
});

test("a switch follows the state, not the last click", () => {
  const box = (on: boolean) => h("DIV", {}, h("INPUT", on ? { name: "guard", checked: "" } : { name: "guard" }));
  const page = box(false);
  page.childNodes[0].checked = true;
  draw(page, box(false));
  assert.equal(page.childNodes[0].checked, false);
});
