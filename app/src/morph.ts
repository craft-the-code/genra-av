// Draws a page by changing what differs from what is already there (test/morph.test.ts). The page used
// to be replaced whole on every render, eight times a second while a scan reports its progress: a
// button could be gone between pressing and letting go of the mouse, so the click was lost, and
// spinners and bars started over each time.

/** What makes an element the same one after a redraw. A button that now does something else is a new
 * button: a press that began on "Dừng" must not end on "Quét nhanh máy". */
const IDENTITY = ["id", "name", "value", "data-fid", "data-action", "data-id", "data-path", "data-page"];

export function sameNode(a: Node, b: Node): boolean {
  if (a.nodeType !== b.nodeType || a.nodeName !== b.nodeName) return false;
  if (a.nodeType !== 1) return true;
  return IDENTITY.every((k) => (a as Element).getAttribute(k) === (b as Element).getAttribute(k));
}

const named = (n: Node) => n.nodeType === 1 && IDENTITY.some((k) => (n as Element).getAttribute(k) !== null);

/** Makes `from`'s children look like `to`'s, keeping every node that stays the same one. */
export function morphChildren(from: Node, to: Node): void {
  let at: ChildNode | null = from.firstChild;
  for (const want of Array.from(to.childNodes)) {
    let have: ChildNode | null = at;
    if (have && !sameNode(have, want)) {
      // One with a name may have moved down because something was added before it.
      have = null;
      if (named(want)) for (let n: ChildNode | null = at; n && !have; n = n.nextSibling) if (sameNode(n, want)) have = n;
    }
    if (have) {
      // What stood before it is gone. Taking that away, not moving `have`, keeps its focus and motion.
      while (at && at !== have) {
        const next: ChildNode | null = at.nextSibling;
        from.removeChild(at);
        at = next;
      }
      at = have.nextSibling;
      morphNode(have, want);
    } else from.insertBefore(want, at);
  }
  while (at) {
    const next: ChildNode | null = at.nextSibling;
    from.removeChild(at);
    at = next;
  }
}

function morphNode(from: Node, to: Node): void {
  if (from.nodeType !== 1) {
    if (from.nodeValue !== to.nodeValue) from.nodeValue = to.nodeValue;
    return;
  }
  const a = from as Element;
  const b = to as Element;
  for (const name of a.getAttributeNames()) {
    // Opened by the user, not by the page.
    if (!b.hasAttribute(name) && !(a.nodeName === "DETAILS" && name === "open")) a.removeAttribute(name);
  }
  for (const name of b.getAttributeNames()) if (a.getAttribute(name) !== b.getAttribute(name)) a.setAttribute(name, b.getAttribute(name)!);
  if (a.nodeName === "TEXTAREA") {
    // What is typed is kept in the state, so this only changes a text the page itself replaced.
    const area = a as HTMLTextAreaElement;
    if (area.value !== (b.textContent ?? "")) area.value = b.textContent ?? "";
    return;
  }
  // Attributes only set how a box starts; a switch whose change was refused must go back.
  if (a.nodeName === "INPUT") (a as HTMLInputElement).checked = b.hasAttribute("checked");
  morphChildren(a, b);
}
