import { LANG, T } from "./i18n.js";

export const esc = (v) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
export const list = (value) => (value == null ? [] : Array.isArray(value) ? value : [value]);
export const num = (n) => Number(n || 0).toLocaleString(LANG);

// Units and time, one way for every page: a space before the unit, a 24-hour clock.
const fixed = (n, d) => n.toLocaleString(LANG, { minimumFractionDigits: d, maximumFractionDigits: d });
export function bytes(n) {
  n = Number(n) || 0;
  if (n < 1024) return Math.round(n) + " " + T("Б");
  const units = [T("КиБ"), T("МиБ"), T("ГиБ"), T("ТиБ")];
  let i = -1;
  do {
    n /= 1024;
    i++;
  } while (n >= 1024 && i < 3);
  return fixed(n, 1) + " " + units[i];
}
/** `null` — not known yet. */
export const rate = (n) => (n == null ? "—" : bytes(n) + T("/с"));
export const ms = (n) => num(Math.round(n)) + " " + T("мс");
export function duration(ms) {
  const s = Math.floor(ms / 1000),
    m = Math.floor(s / 60),
    h = Math.floor(m / 60),
    pad = (n) => String(n).padStart(2, "0");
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
export const clock = (t) =>
  new Date(t).toLocaleTimeString(LANG, { hourCycle: "h23", hour: "2-digit", minute: "2-digit", second: "2-digit" });
export const day = (t) => new Date(t).toLocaleDateString(LANG, { day: "numeric", month: "short", year: "numeric" });
export const dateTime = (t) => day(t) + ", " + clock(t);
/** How long ago: «только что», «5 мин назад», «2 ч назад». */
export function ago(t, now = Date.now()) {
  const d = (now - t) / 1000;
  return d < 90
    ? T("только что")
    : d < 5400
      ? T`${Math.round(d / 60)} мин назад`
      : d < 129600
        ? T`${Math.round(d / 3600)} ч назад`
        : T`${Math.round(d / 86400)} дн назад`;
}

/** Text from the network with its hidden and direction-changing characters shown as ⟨U+202E⟩; the
 *  server writes those of the names it checks as \\u{202e}. */
export const visible = (s) =>
  String(s ?? "")
    .replace(/\\u\{([0-9a-f]{1,6})\}/g, (_, hex) => `⟨U+${hex.toUpperCase().padStart(4, "0")}⟩`)
    .replace(
      /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g,
      (c) => `⟨U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}⟩`,
    );

export function download(text, name, type = "application/yaml") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export const inView = (e) => {
  const r = e.getBoundingClientRect();
  return r.bottom > 0 && r.top < innerHeight;
};

/** The token in what was pasted: the line the process prints, a link, `#token=…` or the token itself. */
export const tokenOf = (text) => /token=([^&\s]+)/.exec(text)?.[1] ?? text.replace(/\s/g, "");

const PORTS = { http: 80, ws: 80, https: 443, wss: 443 };
/** Reads what people paste: an address of the browser, a name, `name:port`, an IP. Gives `{ host, port, given }` or null. */
export function target(text) {
  text = text.trim();
  const url = /^([a-z][a-z0-9+.-]*):\/\//i.exec(text),
    rest = (url ? text.slice(url[0].length) : text).replace(/[/?#].*$/, "").replace(/^.*@/, "");
  const m =
    /^\[([0-9a-f:.]+)\](?::(\d+))?$/i.exec(rest) ||
    (rest.split(":").length > 2 ? /^([0-9a-f:.]+)$/i.exec(rest) : /^([^\s:[\]]+)(?::(\d+))?$/.exec(rest));
  if (!m) return null;
  const port = m[2] ? +m[2] : PORTS[url?.[1].toLowerCase()] || 443;
  let host = m[1];
  if (!host.includes(":"))
    try {
      host = new URL("http://" + host).hostname;
    } catch {
      return null;
    }
  return port > 0 && port < 65536 ? { host: host.includes(":") ? `[${host}]` : host, port, given: !!m[2] } : null;
}
export const isAddress = (ip) =>
  /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) ? ip.split(".").every((n) => n < 256) : /^[0-9a-f]*:[0-9a-f:.]*:[0-9a-f:.]*$/i.test(ip);
