import { flush } from "solid-js";
import { tab } from "./persist.ts";
import type { View, Done } from "./types.ts";

// The address of what is on screen: `#/connections?q=…`, `#/adblock/log`, `#/config/outbounds.имя`.
// `#token=…` is not an address of a page and is read by store.ts.
const KEY = "ours-place",
  VIEWS = new Set<string>(["overview", "config", "connections", "adblock", "events", "clients"]);
type Place = { view: View; sub: string; params: URLSearchParams };
type Shown = { sub?: string; params?: Record<string, string | undefined> };
type Part = { read: () => Shown; write: (p: Place) => void };
const parts: Partial<Record<View, Part>> = {};
/** Where `/` goes in a section that has no visible field marked `data-search`: `searchers.adblock = () => …`. */
export const searchers: Partial<Record<View, () => Done>> = {};
let current = (): View => "overview",
  open: (view: View) => void = () => {},
  applying = false,
  ready = false;

const isView = (name: string): name is View => VIEWS.has(name);
export function parse(hash: string | null): Place | null {
  const m = /^#\/([^/?]*)\/?([^?]*)\??(.*)$/.exec(hash || "");
  if (!m || !isView(m[1])) {
    return null;
  }
  let sub = m[2];
  try {
    sub = decodeURIComponent(m[2]);
  } catch {
    // Shown as it is written.
  }
  return { view: m[1], sub, params: new URLSearchParams(m[3]) };
}
const enc = (s: string) => encodeURIComponent(s).replaceAll("%2F", "/").replaceAll("%5B", "[").replaceAll("%5D", "]");
/** The hash of a place, for links: `address('config', { sub: 'groups.main' })`. */
export function address(view: View, { sub = "", params = {} }: Shown = {}): string {
  const q = new URLSearchParams(Object.entries(params).flatMap(([k, v]) => (v ? [[k, v]] : [])));
  return `#/${view}${sub ? "/" + enc(sub) : ""}${q.size ? "?" + q.toString() : ""}`;
}
const here = () => {
  const v = current();
  return address(v, parts[v]?.read() || {});
};

/** A section tells what of it belongs in the address: `read()` gives `{ sub, params }`, `write({ sub, params })` shows it. */
export function place(view: View, part: Part): void {
  parts[view] = part;
}

/** The place changed: `push` makes a step for «Назад», without it the step is replaced. */
export function moved(push = false): void {
  if (applying || !ready) {
    return;
  }
  const next = here();
  tab.set(KEY, next);
  if (next === location.hash) {
    return;
  }
  try {
    history[push ? "pushState" : "replaceState"](null, "", next);
  } catch {
    // A frame may refuse history; the page works without it.
  }
}
/** Runs `fn`, whose steps are parts of one move: none of them is written to the address. */
export function quiet<R>(fn: () => R): R {
  const was = applying;
  applying = true;
  try {
    return fn();
  } finally {
    applying = was;
  }
}
/** Opens a place by `{ view, sub, params }`. */
export function go(to: { view: View; sub?: string; params?: URLSearchParams | Record<string, string> }, push = true): void {
  const p = { sub: "", ...to, params: to.params instanceof URLSearchParams ? to.params : new URLSearchParams(to.params) };
  // The address is written from what is shown, so that has to be there first.
  quiet(() => {
    open(p.view);
    parts[p.view]?.write(p);
    flush();
  });
  moved(push);
}
export const first = (): Place | null => parse(location.hash) || parse(tab.get(KEY));
/** Called once the first data is here: the place in the address is shown. */
export function arrive(): void {
  if (ready) {
    return;
  }
  const p = first();
  ready = true;
  if (p) {
    go(p, false);
  } else {
    moved();
  }
}
export function connect(view: () => View, show: (view: View) => void): void {
  current = view;
  open = show;
  addEventListener("popstate", () => {
    const p = parse(location.hash);
    if (p && ready) {
      go(p, false);
    }
  });
}
