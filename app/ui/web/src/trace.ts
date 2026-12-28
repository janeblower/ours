import { createSignal } from "solid-js";
import { T, counted } from "./i18n.ts";
import { esc, visible, closest, sure } from "./util.ts";
import { model, previewModel, snap } from "./store.ts";
import {
  CONTINUING,
  GROUP_TYPES,
  closeGraphPopover,
  configObject,
  dnsServerType,
  exits,
  openPopover,
  pathD,
  popoverAction,
  rankName,
} from "./graph.ts";
import { RANKS, placeText } from "./words.ts";
import type { Connection, Rule, Step } from "./types.ts";

export const missed = (n: number): string => T`${counted(n, T("правило"), T("правила"), T("правил"))} не совпало`;
const say = (v: string | null | undefined) => esc(visible(v));
export const CHANGED = T("Конфиг изменился, этого правила больше нет");

// A rule as the trace writes it, to find it again after the rules moved.
const NOT_CONDITIONS = new Set(["action", "outbound", "method", "sniffer", "server", "invert", "skip_adblock"]);
const conditions = (r: Rule) =>
  Object.entries(r)
    .filter(([k]) => !NOT_CONDITIONS.has(k))
    .map(([k, v]) => `${k}=${Array.isArray(v) ? `[${v.join(" ")}]` : String(v)}`)
    .join(" ");
const actionOf = (r: Rule) => (r.action === "sniff" ? (r.sniffer ? `sniff(${r.sniffer})` : "sniff") : r.action || `route(${r.outbound})`);
type Written = [conditions: string, action: string];
const written = new WeakMap<Array<Rule>, Array<Written>>();
function rulesNow() {
  const rules = model.v?.config.route?.rules || [],
    was = written.get(rules);
  if (was) {
    return was;
  }
  const now = rules.map((r): Written => [conditions(r), actionOf(r)]);
  written.set(rules, now);
  return now;
}
/** Where the rule a connection went by stands now, as an id of the graph; null when it is gone. */
export function ruleNow(c: Connection, t: Step): string | null {
  const rules = rulesNow(),
    here = !previewModel.v && String(c.revision) === String(sure(snap.v).revision).split("-")[0];
  if (here || c.revision === undefined) {
    return `route.rules[${t.index}]`;
  }
  // Of equal rules the nearest; one with the same conditions and another action is still that rule.
  const near = (test: (r: Written) => boolean) =>
    rules
      .map((r, i) => (test(r) ? i : -1))
      .filter((i) => i >= 0)
      .sort((a, b) => Math.abs(a - t.index) - Math.abs(b - t.index))
      .at(0);
  const i = near((r) => r[0] === t.rule && r[1] === t.action) ?? (t.rule ? near((r) => r[0] === t.rule) : undefined);
  return i === undefined ? null : `route.rules[${i}]`;
}
/** The number a rule has in the YAML; the rules `dns.listen` adds have none. */
export const ruleNumber = (t: Step): string => (t.yaml === null ? "dns" : String(t.yaml ?? t.index));
export const ruleName = (t: Step): string => (t.yaml === null ? T("из dns.listen") : T`№ ${t.yaml ?? t.index}`);
export const ruleBoth = (t: { yaml?: number | null; index: number | string }): string => placeText(t.yaml, t.index);

export function traceClick(e: Event): void {
  const g = closest(e, ".tgraph");
  if (!g) {
    return;
  }
  const pop = closest(e, ".gpop");
  if (pop) {
    popoverAction(e, pop);
    return;
  }
  const target = closest(e, "[data-cfg]");
  if (!target || target.classList.contains("open")) {
    closeGraphPopover();
    return;
  }
  const id = target.dataset.cfg ?? "",
    found = id ? configObject(model.v?.objects, id) : null;
  openPopover(g, target, id, found?.path || id || T("Правило"), target.dataset.note || "", found?.value);
  const card = sure(g.querySelector(".gpop"));
  if (!id) {
    sure(card.querySelector("pre")).textContent = CHANGED;
    sure(card.querySelector<HTMLElement>(".gacts")).hidden = true;
  }
  sure(card.querySelector<HTMLElement>(".gacts:not([hidden]) button:not([hidden])") || card.querySelector<HTMLElement>(".gx")).focus({
    preventScroll: true,
  });
  card.scrollIntoView({ block: "nearest" });
}
// A connection trace as a cut-down config graph: the inbound, only the rules that were
// evaluated, and the chain that carried the connection (or the final action).
const [traceExpanded, setExpanded] = createSignal<Array<string>>([]);
export const expandTrace = (id: string): void => {
  setExpanded((ids) => [...ids, id]);
};
export const isExpanded = (c: Connection): boolean => traceExpanded().includes(c.id);
export type Fold = { skip: Array<Step> };
// The rules of a trace, with long runs of misses as `{skip: [...]}` unless `expanded`: the trace
// is about what matched.
export function foldMisses(trace: Array<Step>, expanded: boolean): Array<Step | Fold> {
  const out: Array<Step | Fold> = [];
  for (let i = 0; i < trace.length;) {
    let j = i;
    while (j < trace.length && !trace[j].matched) {
      j++;
    }
    if (j - i >= 4 && !expanded) {
      out.push({ skip: trace.slice(i, j) });
      i = j;
    } else {
      for (; i < j; i++) {
        out.push(trace[i]);
      }
    }
    if (i < trace.length) {
      out.push(trace[i++]);
    }
  }
  return out;
}
function ipValue(address: string) {
  const ip = address.replaceAll(/^\[|\]$/g, "");
  if (ip.includes(":")) {
    const [head, tail = ""] = ip.split("::"),
      h = head ? head.split(":") : [],
      t = tail ? tail.split(":") : [];
    if (!ip.includes("::") && h.length !== 8) {
      return null;
    }
    return {
      v6: true,
      n: [...h, ...Array.from({ length: Math.max(0, 8 - h.length - t.length) }, () => "0"), ...t].reduce(
        (n, p) => n * 65_536n + BigInt(Number.parseInt(p || "0", 16) || 0),
        0n,
      ),
    };
  }
  const p = ip.split(".").map(Number);
  return p.length === 4 && p.every((x) => Number.isInteger(x) && x >= 0 && x < 256)
    ? { v6: false, n: p.reduce((n, x) => n * 256n + BigInt(x), 0n) }
    : null;
}
function inRange(ip: string, cidr: string) {
  const [base, bits] = cidr.split("/"),
    a = ipValue(ip),
    b = ipValue(base);
  if (!a || !b || a.v6 !== b.v6) {
    return false;
  }
  const width = a.v6 ? 128n : 32n,
    shift = width - BigInt(bits ?? width);
  return a.n >> shift === b.n >> shift;
}
export const hostOf = (address: string): string => (/^\[(.*)\]:\d+$/.exec(address) || /^(.*):\d+$/.exec(address))?.[1] ?? address;
function fakePool(ip: string) {
  for (const [i, s] of (sure(snap.v).config.dns?.servers || []).entries()) {
    if (dnsServerType(s) === "fakeip" && [s.inet4_range, s.inet6_range].some((r) => r && inRange(ip, r))) {
      return s.tag || String(i);
    }
  }
  return null;
}
// How the destination domain became known before the rules: a FakeIP address taken for its
// domain, a reverse-mapped real address, or a pool address nobody was given (rejected).
function traceStep(c: Connection): { html: string; missing?: boolean } | null {
  const name = c.domain || hostOf(c.destination || ""),
    card = (cls: string, title: string, sub: string, why: string, cfg: string) =>
      `<div class="gcard dnss${cls}" data-step tabindex="0" role="button" data-cfg="${esc(cfg)}" data-note="${esc(why)}" title="${esc(why)}"><span class="gline"><b>${say(title)}</b></span><span class="t">${say(sub)}</span></div>`;
  if (c.fake) {
    const ip = hostOf(c.fake),
      tag = fakePool(ip);
    return {
      html: card(
        "",
        "FakeIP · " + (tag || "fakeip"),
        `${ip} → ${name}`,
        T("Клиент подключился к адресу из пула FakeIP; домен восстановлен до правил"),
        `dns-server[${tag}]`,
      ),
    };
  }
  if (c.reverse) {
    return {
      html: card(
        "",
        "reverse mapping",
        `${c.reverse} → ${name}`,
        T("Домен восстановлен по последнему DNS-ответу для этого адреса (reverse_mapping)"),
        "dns.reverse_mapping",
      ),
    };
  }
  const host = hostOf(c.original || ""),
    tag = host && fakePool(host);
  return tag
    ? {
        html: card(
          " invalid",
          "FakeIP · " + tag,
          T`${host} → запись не найдена`,
          T(
            "Адрес из пула FakeIP, которого никому не выдавали: соединение закрыто до правил. Включите секцию cache, чтобы записи переживали перезапуск",
          ),
          `dns-server[${tag}]`,
        ),
        missing: true,
      }
    : null;
}
export function traceDecision(c: Connection): Step | null {
  const last = (c.trace || []).at(-1);
  return last && last.matched && !CONTINUING.route.includes(last.action) ? last : null;
}
export function traceGraphHtml(c: Connection): string {
  const trace = c.trace || [],
    decided = traceDecision(c),
    cfg = sure(snap.v).config,
    step = traceStep(c);
  const ruleText = (s: string) =>
    !s ? `<span class="k">${T("Любое соединение")}</span>` : say(s).replaceAll(/(^|[ (])([a-z_]+)=/g, '$1<span class="k">$2</span> ');
  const target = (a: string) => /^route\((.*)\)$/.exec(a)?.[1] ?? a;
  const row = (t: Step) => {
    const now = ruleNow(c, t),
      cont = CONTINUING.route.includes(t.action),
      decision = t === decided;
    const pill = !t.matched
      ? T('<span class="pill cont">не совпало</span>')
      : cont
        ? `<span class="pill cont">${esc(t.action)} ↓</span>`
        : t.action === "reject"
          ? '<span class="pill rej">reject</span>'
          : t.action === "hijack-dns"
            ? '<span class="pill dns">hijack-dns</span>'
            : `<span class="pill">${say(target(t.action))}</span>`;
    return `<div class="grow ${t.matched ? "hit" : "miss"}${decision ? " decision" : " noport"}" tabindex="0" role="button" data-cfg="${now || ""}" data-note="${now ? "" : esc(ruleBoth(t)) + " · "}${say(t.why || (t.matched ? T("совпало") : T("не совпало")))}" title="${esc(ruleBoth(t))}&#10;${say(t.why || t.rule)}"><span class="gi">${ruleNumber(t)}</span><span class="gc">${ruleText(t.rule)}</span>${pill}</div>`;
  };
  const rows = foldMisses(trace, isExpanded(c)).map((t) =>
    "skip" in t
      ? `<button class="grow skip noport" data-expand="${esc(c.id)}"><span class="gi">${ruleNumber(t.skip[0])}–${ruleNumber(sure(t.skip.at(-1)))}</span><span class="gc"><span class="k">${missed(t.skip.length)} · ${T("показать")}</span></span></button>`
      : row(t),
  );
  if (!decided && c.chain.length) {
    rows.push(
      `<div class="grow final hit decision" tabindex="0" role="button" data-cfg="route.final" data-note="${T("ни одно правило не завершило маршрут")}"><span class="gi">∗</span><span class="gc"><span class="k">${T("final — правила не совпали")}</span></span><span class="pill">${say(c.chain[0])}</span></div>`,
    );
  }
  if (!rows.length) {
    rows.push(
      `<div class="grow noport"><span class="gi">—</span><span class="gc"><span class="k">${c.trace_truncated ? T("трассировка сокращена") : T("правила не проверялись")}</span></span></div>`,
    );
  }
  const outs = new Map(exits(cfg).map((o, i) => [o.tag || String(i), o]));
  const card = (cls: string, title: string, sub: string, ref = "", note = "") =>
    `<div class="gcard ${cls}" data-chain${ref ? ` tabindex="0" role="button" data-cfg="${esc(ref)}" data-note="${say(note)}"` : ""}><span class="gline"><b title="${say(title)}">${say(title)}</b></span>${sub ? `<span class="t" title="${say(sub)}">${say(sub)}</span>` : ""}</div>`;
  const by = decided ? ruleNow(c, decided) || "" : "";
  let chain = c.chain.map((tag, k) => {
    const o = outs.get(tag);
    if (!o) {
      return tag === "reject" ? card("action reject", "reject", "", by, T("действие правила")) : card("leaf", tag, "", `outbound[${tag}]`);
    }
    const next = c.chain[k + 1];
    return card(
      GROUP_TYPES.includes(o.type) ? "group" : "leaf",
      tag,
      (GROUP_TYPES.includes(o.type) ? RANKS[rankName(o)] || rankName(o) : o.type) +
        (o.server ? ` · ${o.server}${o.server_port ? ":" + o.server_port : ""}` : ""),
      `outbound[${tag}]`,
      next ? T("выбран: ") + next : "",
    );
  });
  if (decided?.action === "hijack-dns") {
    chain = [card("dnss", "DNS", "hijack-dns → dns.rules", by, T("действие правила"))];
  }
  if (!chain.length && step?.missing) {
    chain = [card("action reject", "reject", T("FakeIP: запись не найдена"))];
  }
  if (!chain.length && c.state === "rejected") {
    chain = [
      card(
        "action reject",
        decided ? T`Отклонено правилом ${ruleName(decided)}` : T("Отклонено"),
        decided ? decided.rule || T("Любое соединение") : "",
        by,
        T("действие правила"),
      ),
    ];
  }
  const inbound = (cfg.inbounds || []).find((v, i) => (v.tag || String(i)) === c.inbound);
  return `<div class="tscroll"><div class="tgraph${step ? " with-step" : ""}"><div class="tcol">${card("inbound", c.inbound || "—", inbound?.type || "", `inbound[${c.inbound}]`).replace(" data-chain", " data-in")}</div>${step ? `<div class="tstep">${step.html}</div>` : ""}<section class="gblock trules"><header><b>route.rules</b><span>${trace.length} ${T("проверено")}${c.trace_truncated ? T(" · сокращено") : ""}</span></header><div class="grows">${rows.join("")}</div></section><div class="tchain">${chain.join("") || T('<span class="note">Выбор маршрута…</span>')}</div><div class="gpop" hidden></div></div></div>`;
}
export function drawTraceGraph(root: HTMLElement | undefined): void {
  const g = root?.querySelector<HTMLElement>(".tgraph");
  if (!g || !g.offsetWidth) {
    return;
  }
  g.querySelector("svg.gedges")?.remove();
  const base = g.getBoundingClientRect(),
    r = (el: Element) => {
      const b = el.getBoundingClientRect();
      return { l: b.left - base.left, r: b.right - base.left, cy: (b.top + b.bottom) / 2 - base.top };
    };
  const lines: Array<{ kind: string; pts: Array<[number, number]> }> = [],
    link = (a: Element | null | undefined, b: Element | null | undefined, kind: string) => {
      if (!a || !b) {
        return;
      }
      const s = r(a),
        t = r(b),
        x = (s.r + t.l) / 2;
      lines.push({
        kind,
        pts:
          Math.abs(s.cy - t.cy) < 1
            ? [
                [s.r, s.cy],
                [t.l - 2, t.cy],
              ]
            : [
                [s.r, s.cy],
                [x, s.cy],
                [x, t.cy],
                [t.l - 2, t.cy],
              ],
      });
    };
  const chain = [...g.querySelectorAll("[data-chain]")],
    decision = g.querySelector(".grow.decision");
  const step = g.querySelector("[data-step]");
  link(g.querySelector("[data-in]"), step || g.querySelector(".grow"), "input");
  if (step && step.classList.contains("invalid")) {
    link(step, chain[0], "reject");
  } else {
    link(step, g.querySelector(".grow"), "dns");
  }
  link(
    decision,
    chain[0],
    chain[0]?.classList.contains("reject")
      ? "reject"
      : chain[0]?.classList.contains("dnss")
        ? "dns"
        : decision?.classList.contains("final")
          ? "final"
          : "route",
  );
  for (let i = 1; i < chain.length; i++) {
    link(chain[i - 1], chain[i], "sel");
  }
  const ns = "http://www.w3.org/2000/svg",
    svg = document.createElementNS(ns, "svg");
  svg.classList.add("gedges");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("width", String(g.scrollWidth));
  svg.setAttribute("height", String(g.scrollHeight));
  const defs = document.createElementNS(ns, "defs");
  for (const k of ["route", "final", "reject", "dns", "input", "sel"]) {
    const m = document.createElementNS(ns, "marker");
    for (const [a, v] of Object.entries({
      id: "tm-" + k,
      viewBox: "0 0 10 10",
      refX: "9",
      refY: "5",
      markerWidth: "9",
      markerHeight: "9",
      orient: "auto",
      markerUnits: "userSpaceOnUse",
    })) {
      m.setAttribute(a, v);
    }
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", "M0 0L10 5L0 10z");
    p.classList.add("gtip", "k-" + k);
    m.append(p);
    defs.append(m);
  }
  svg.append(defs);
  for (const L of lines) {
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", pathD(L, []));
    p.setAttribute("class", "edge-line k-" + L.kind);
    p.setAttribute("marker-end", `url(#tm-${L.kind})`);
    svg.append(p);
  }
  g.prepend(svg);
}
