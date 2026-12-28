import { esc } from "./util.ts";

const KEY = /\s*:(?=\s|$)/y,
  FLOW_KEY = /\s*:(?=[\s,[\]{}]|$)/y,
  QUOTED_KEY = /\s*:/y;
const PLAIN = /(?:[^\s:]|:(?=\S))(?:[^\s:]|:(?=\S)|\s+(?=[^\s#]))*/y;
const FLOW_PLAIN = /(?:[^\s:,[\]{}]|:(?=[^\s,[\]{}]))(?:[^\s:,[\]{}]|:(?=[^\s,[\]{}])|\s+(?=[^\s#]))*/y;
const QUOTED: Record<string, RegExp> = { '"': /(?:[^"\\]|\\.)*"/y, "'": /(?:[^']|'')*'(?!')/y };
const MARK = /[&*!][^\s,[\]{}]*/y,
  BLOCK = /[|>][-+\d]*(?=\s*$|\s+#)/y,
  DASH = /[-?](?=\s|$)/y;
const LITERAL = /^(?:true|false|null|~|[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[-+]?\d+)?|0x[\da-f]+|0o[0-7]+|[-+]?\.inf|\.nan)$/i;

const span = (kind: string, text: string) => text && `<span class="y-${kind}">${esc(text)}</span>`;

/** The lines of a YAML text as HTML with its parts coloured; a text with mistakes is coloured as far as it is understood. */
export function ink(text: string): Array<string> {
  // What goes on from line to line: an open quote, the depth of brackets, the indent a block scalar is deeper than.
  let quote = "",
    depth = 0,
    block: number | null = null;
  return text.split("\n").map((line) => {
    let at = 0,
      out = "",
      indent = line.search(/\S/) - 1;
    const take = (re: RegExp): string => {
      re.lastIndex = at;
      const m = re.exec(line);
      if (m) {
        at = re.lastIndex;
      }
      return m?.[0] ?? "";
    };
    if (block !== null) {
      if (!line.trim() || line.search(/\S/) > block) {
        return span("str", line);
      }
      block = null;
    }
    while (at < line.length) {
      const from = at,
        c = line[at];
      let s = "";
      if (!quote && /\s/.test(c)) {
        out += take(/\s+/y);
        continue;
      }
      if (!quote && c === "#" && (!at || /\s/.test(line[at - 1]))) {
        return out + span("note", line.slice(at));
      }
      if (quote || c === '"' || c === "'") {
        const open = quote || c;
        if (!quote) {
          at++;
        }
        quote = take(QUOTED[open]) ? "" : open;
        if (quote) {
          at = line.length;
        }
        s = line.slice(from, at);
        const colon = !quote && take(depth ? QUOTED_KEY : KEY);
        if (colon) {
          indent = from;
        }
        out += span(colon ? "key" : "str", s) + (colon || "");
      } else if (!depth && (s = take(DASH))) {
        indent = from;
        out += s;
      } else if ((s = take(MARK))) {
        out += span("mark", s);
      } else if (!depth && (s = take(BLOCK))) {
        block = indent;
        out += span("mark", s);
      } else if ("[{".includes(c)) {
        depth++;
        at++;
        out += c;
      } else if (depth && "]}".includes(c)) {
        depth--;
        at++;
        out += c;
      } else if ((s = take(depth ? FLOW_PLAIN : PLAIN))) {
        const colon = take(depth ? FLOW_KEY : KEY);
        if (colon) {
          indent = from;
        }
        out += (colon ? span("key", s) : LITERAL.test(s) ? span("lit", s) : esc(s)) + (colon || "");
      } else {
        at++;
        out += esc(c);
      }
    }
    return out;
  });
}
export const inked = (text: string): string => ink(text).join("\n");
