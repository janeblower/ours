import type { Path } from "./types.ts";
const STEP = "  ";

type Edit = { from: number; to: number; insert: string; start: number; end: number };
/** Shifts the lines of a selection by two spaces, or back: what to put in place of [from, to) and the selection after it. */
export function shift(text: string, start: number, end: number, back?: boolean): Edit {
  if (start === end && !back) {
    return { from: start, to: end, insert: STEP, start: start + 2, end: start + 2 };
  }
  const from = text.lastIndexOf("\n", start - 1) + 1,
    last = end > start && text[end - 1] === "\n" ? end - 1 : end;
  const next = text.indexOf("\n", last),
    to = next < 0 ? text.length : next,
    lines = text.slice(from, to).split("\n");
  const out = lines.map((l) => (back ? l.replace(/^ {1,2}/, "") : l && STEP + l)),
    first = out[0].length - lines[0].length;
  const insert = out.join("\n");
  return { from, to, insert, start: Math.max(from, start + first), end: Math.max(from, end + insert.length - (to - from)) };
}
/** The spaces a new line after `at` starts with. */
export const indentAt = (text: string, at: number): string => /^ */.exec(text.slice(text.lastIndexOf("\n", at - 1) + 1, at))?.[0] ?? "";

/** The keys of an object's path («groups.auto», «route.rules[3]»): a name may hold dots. */
export function pathKeys(path: string): Path {
  const named =
    /^(inbounds|outbounds|endpoints|groups|subscriptions|rule_sets|dns\.upstreams|adblock\.lists|adblock\.allow_lists)\.(.+)$/.exec(path);
  return named ? [...named[1].split("."), named[2]] : [...path.matchAll(/([^.[\]]+)|\[(\d+)\]/g)].map((m) => (m[2] ? +m[2] : m[1]));
}
/** The top-level keys of a YAML text with their lines, also when the text has mistakes. */
export function sections(text: string): Array<{ name: string; line: number }> {
  const out: Array<{ name: string; line: number }> = [];
  let line = 1;
  for (const m of text.matchAll(/^([A-Za-z_][\w-]*):|\n/gm)) {
    if (m[1]) {
      out.push({ name: m[1], line });
    } else {
      line++;
    }
  }
  return out;
}
export const lineOf = (text: string, at: number): number => {
  let n = 1;
  for (let i = text.indexOf("\n"); i >= 0 && i < at; i = text.indexOf("\n", i + 1)) {
    n++;
  }
  return n;
};

// execCommand is the only way to change a field and keep the browser's own undo.
function put(field: HTMLTextAreaElement, { from, to, insert, start, end }: Edit): void {
  if (field.value.slice(from, to) === insert) {
    return;
  }
  field.setSelectionRange(from, to);
  if (insert) {
    document.execCommand("insertText", false, insert);
  } else {
    document.execCommand("delete");
  }
  field.setSelectionRange(start, end);
}

/** Keys of the YAML field: Tab, Shift+Tab, Enter; after Esc the next Tab leaves the field. */
export function editorKeys(): (e: KeyboardEvent & { currentTarget: HTMLTextAreaElement }) => void {
  let leaving = false;
  return (e) => {
    const t = e.currentTarget,
      plain = !e.ctrlKey && !e.metaKey && !e.altKey;
    if (t.readOnly || e.isComposing || e.key === "Shift") {
      return;
    }
    if (e.key === "Tab" && plain && !leaving) {
      e.preventDefault();
      put(t, shift(t.value, t.selectionStart, t.selectionEnd, e.shiftKey));
      return;
    }
    if (e.key === "Enter" && plain && !e.shiftKey) {
      e.preventDefault();
      const from = t.selectionStart,
        insert = "\n" + indentAt(t.value, from);
      put(t, { from, to: t.selectionEnd, insert, start: from + insert.length, end: from + insert.length });
    }
    leaving = e.key === "Escape";
  };
}
