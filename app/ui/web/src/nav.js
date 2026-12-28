import { flush } from "solid-js";
import { tab } from "./persist.js";

// The address of what is on screen: `#/connections?q=…`, `#/adblock/log`, `#/config/outbounds.имя`.
// `#token=…` is not an address of a page and is read by store.js.
const KEY = "ours-place",
  VIEWS = ["overview", "config", "connections", "adblock", "events", "clients"];
const parts = {};
/** Where `/` goes in a section that has no visible field marked `data-search`: `searchers.adblock = () => …`. */
export const searchers = {};
let current = () => "overview",
  open = () => {},
  applying = false,
  ready = false;

export function parse(hash) {
  const m = /^#\/([^/?]*)\/?([^?]*)\??(.*)$/.exec(hash || "");
  if (!m || !VIEWS.includes(m[1])) return null;
  let sub = m[2];
  try {
    sub = decodeURIComponent(m[2]);
  } catch {}
  return { view: m[1], sub, params: new URLSearchParams(m[3]) };
}
const enc = (s) => encodeURIComponent(s).replace(/%2F/g, "/").replace(/%5B/g, "[").replace(/%5D/g, "]");
/** The hash of a place, for links: `address('config', { sub: 'groups.main' })`. */
export function address(view, { sub = "", params = {} } = {}) {
  const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v));
  return `#/${view}${sub ? "/" + enc(sub) : ""}${q.size ? "?" + q : ""}`;
}
const here = () => {
  const v = current();
  return address(v, parts[v]?.read() || {});
};

/** A section tells what of it belongs in the address: `read()` gives `{ sub, params }`, `write({ sub, params })` shows it. */
export function place(view, part) {
  parts[view] = part;
}

/** The place changed: `push` makes a step for «Назад», without it the step is replaced. */
export function moved(push = false) {
  if (applying || !ready) return;
  const next = here();
  tab.set(KEY, next);
  if (next === location.hash) return;
  // A frame may refuse history; the page works without it.
  try {
    history[push ? "pushState" : "replaceState"](null, "", next);
  } catch {}
}
/** Runs `fn`, whose steps are parts of one move: none of them is written to the address. */
export function quiet(fn) {
  const was = applying;
  applying = true;
  try {
    return fn();
  } finally {
    applying = was;
  }
}
/** Opens a place by its hash or by `{ view, sub, params }`. */
export function go(to, push = true) {
  const p =
    typeof to === "string"
      ? parse(to)
      : { sub: "", ...to, params: to.params instanceof URLSearchParams ? to.params : new URLSearchParams(to.params) };
  if (!p) return false;
  // The address is written from what is shown, so that has to be there first.
  quiet(() => {
    open(p.view);
    parts[p.view]?.write(p);
    flush();
  });
  moved(push);
  return true;
}
export const first = () => parse(location.hash) || parse(tab.get(KEY));
/** Called once the first data is here: the place in the address is shown. */
export function arrive() {
  if (ready) return;
  const p = first();
  ready = true;
  if (p) go(p, false);
  else moved();
}
export function connect(view, show) {
  current = view;
  open = show;
  addEventListener("popstate", () => {
    const p = parse(location.hash);
    if (p && ready) go(p, false);
  });
}
