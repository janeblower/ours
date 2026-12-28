import { LANG, T } from "./i18n.ts";
import type { Problem } from "./types.ts";

/** A value that is there by the time this code runs. */
export function sure<V>(value: V | null | undefined): V {
  if (value === null || value === undefined) {
    throw new Error("a value is missing");
  }
  return value;
}
export const absent = (value: unknown): value is null | undefined => value === null || value === undefined;
/** The element around the place of an event. */
export const closest = (e: Event, selector: string): HTMLElement | null =>
  e.target instanceof Element ? e.target.closest<HTMLElement>(selector) : null;
export const flag = (on: unknown): "true" | "false" => (on ? "true" : "false");
/** Whether an element holds the place of an event, or what the focus goes to. */
export const holds = (box: Node, target: EventTarget | null): boolean => target instanceof Node && box.contains(target);
/** The place of an element in a list, or -1. */
export const placeOf = (items: Array<Element>, el: EventTarget | null): number => (el instanceof Element ? items.indexOf(el) : -1);
export const problemOf = (error: unknown): Problem => (error instanceof Error ? error : new Error(String(error)));
export const sleep = (ms: number): Promise<void> =>
  new Promise((done) => {
    setTimeout(done, ms);
  });
/** Reads a text this page or the Admin API wrote. */
export function readJson<V>(text: string): V {
  // oxlint-disable-next-line typescript/no-unsafe-return
  return JSON.parse(text);
}

const ENTITIES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const esc = (v: string | number | null | undefined): string => String(v ?? "").replaceAll(/[&<>"']/g, (c) => ENTITIES[c]);
export const list = <V>(value: V | Array<V> | null | undefined): Array<V> => (absent(value) ? [] : Array.isArray(value) ? value : [value]);
export const num = (n: number | null | undefined): string => Number(n || 0).toLocaleString(LANG);

// Units and time, one way for every page: a space before the unit, a 24-hour clock.
const fixed = (n: number, d: number) => n.toLocaleString(LANG, { minimumFractionDigits: d, maximumFractionDigits: d });
export function bytes(size: number | null | undefined): string {
  let n = Number(size) || 0;
  if (n < 1024) {
    return Math.round(n) + " " + T("Б");
  }
  const units = [T("КиБ"), T("МиБ"), T("ГиБ"), T("ТиБ")];
  let i = -1;
  do {
    n /= 1024;
    i++;
  } while (n >= 1024 && i < 3);
  return fixed(n, 1) + " " + units[i];
}
/** `null` — not known yet. */
export const rate = (n: number | null | undefined): string => (absent(n) ? "—" : bytes(n) + T("/с"));
export const ms = (n: number): string => num(Math.round(n)) + " " + T("мс");
export function duration(ms: number): string {
  const s = Math.floor(ms / 1000),
    m = Math.floor(s / 60),
    h = Math.floor(m / 60),
    pad = (n: number) => String(n).padStart(2, "0");
  return s < 10
    ? fixed(ms / 1000, 1) + " " + T("с")
    : s < 60
      ? s + " " + T("с")
      : m < 60
        ? T`${m} мин ${pad(s % 60)} с`
        : h < 24
          ? T`${h} ч ${pad(m % 60)} мин`
          : T`${Math.floor(h / 24)} д ${h % 24} ч`;
}
export const clock = (t: number | Date): string =>
  new Date(t).toLocaleTimeString(LANG, { hourCycle: "h23", hour: "2-digit", minute: "2-digit", second: "2-digit" });
export const day = (t: number | Date): string => new Date(t).toLocaleDateString(LANG, { day: "numeric", month: "short", year: "numeric" });
export const dateTime = (t: number | Date): string => day(t) + ", " + clock(t);
/** How long ago: «только что», «5 мин назад», «2 ч назад». */
export function ago(t: number, now = Date.now()) {
  const d = (now - t) / 1000;
  return d < 90
    ? T("только что")
    : d < 5400
      ? T`${Math.round(d / 60)} мин назад`
      : d < 129_600
        ? T`${Math.round(d / 3600)} ч назад`
        : T`${Math.round(d / 86_400)} дн назад`;
}

/** Text from the network with its hidden and direction-changing characters shown as ⟨U+202E⟩; the
 *  server writes those of the names it checks as \\u{202e}. */
export const visible = (s: string | null | undefined): string =>
  String(s ?? "")
    .replaceAll(/\\u\{([0-9a-f]{1,6})\}/g, (_, hex: string) => `⟨U+${hex.toUpperCase().padStart(4, "0")}⟩`)
    .replaceAll(
      // oxlint-disable-next-line no-control-regex
      /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g,
      (c) => `⟨U+${sure(c.codePointAt(0)).toString(16).toUpperCase().padStart(4, "0")}⟩`,
    );

export function download(text: string, name: string, type = "application/yaml"): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export const inView = (e: Element): boolean => {
  const r = e.getBoundingClientRect();
  return r.bottom > 0 && r.top < innerHeight;
};

/** The token in what was pasted: the line the process prints, a link, `#token=…` or the token itself. */
export const tokenOf = (text: string): string => /token=([^&\s]+)/.exec(text)?.[1] ?? text.replaceAll(/\s/g, "");

const PORTS: Record<string, number> = { http: 80, ws: 80, https: 443, wss: 443 };
export type Target = { host: string; port: number; given: boolean };
/** Reads what people paste: an address of the browser, a name, `name:port`, an IP. Gives `{ host, port, given }` or null. */
export function target(pasted: string): Target | null {
  const text = pasted.trim();
  const url = /^([a-z][a-z0-9+.-]*):\/\//i.exec(text),
    rest = (url ? text.slice(url[0].length) : text).replace(/[/?#].*$/, "").replace(/^.*@/, "");
  const m =
    /^\[([0-9a-f:.]+)\](?::(\d+))?$/i.exec(rest) ||
    (rest.split(":").length > 2 ? /^([0-9a-f:.]+)$/i.exec(rest) : /^([^\s:[\]]+)(?::(\d+))?$/.exec(rest));
  if (!m) {
    return null;
  }
  const port = m[2] ? +m[2] : PORTS[url?.[1].toLowerCase() ?? ""] || 443;
  let host = m[1];
  if (!host.includes(":")) {
    try {
      host = new URL("http://" + host).hostname;
    } catch {
      return null;
    }
  }
  return port > 0 && port < 65_536 ? { host: host.includes(":") ? `[${host}]` : host, port, given: !!m[2] } : null;
}
export const isAddress = (ip: string): boolean =>
  /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) ? ip.split(".").every((n) => Number(n) < 256) : /^[0-9a-f]*:[0-9a-f:.]*:[0-9a-f:.]*$/i.test(ip);
