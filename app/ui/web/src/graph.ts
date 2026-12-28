import { flush } from "solid-js";
import { T, counted } from "./i18n.ts";
import { esc, list, ms, visible, absent, closest, problemOf, readJson, sure } from "./util.ts";
import { RANKS, placeText } from "./words.ts";
import * as nav from "./nav.ts";
import { openYamlAt } from "./Config.tsx";
import { inked } from "./yaml-ink.ts";
import { snap, draft, model, view, sourceMode, action, api, ask, toast, setDraft, syncDraft, busy, box } from "./store.ts";
import { copyText } from "./ui/kit.tsx";
import { goConnections } from "./Connections.tsx";
import { duplicate } from "./Add.tsx";
import type {
  Component,
  ConfigView,
  Connection,
  ConnectionList,
  DnsServer,
  Entity,
  Group,
  JsonValue,
  Objects,
  Path,
  Rule,
} from "./types.ts";

const $ = (id: string) => document.getElementById(id);
type Section = "route" | "dns";
type EdgeKind = "route" | "final" | "reject" | "dns" | "input" | "sel" | "cand" | "detour";
type Edge = { from: string; to: string; kind: EdgeKind };
type Member = { tag: string; to: string; weak: boolean; kind: "sel" | "cand"; net: string; ms?: number | null; folded?: boolean };
type Choice = { config: Entity; live: Group | null | undefined; tcp: Array<string>; udp: Array<string> };
type Common = {
  id: string;
  dependencies: Array<string>;
  unresolved: Array<string>;
  subscription?: string | null;
  tag?: string;
  needs?: Array<string>;
  alone?: boolean;
  unused?: boolean;
  text?: string;
};
type InboundNode = Common & { kind: "inbound"; tag: string; config: Entity; area: "in" };
type SetNode = Common & { kind: "rule-set"; tag: string; config: Entity; area: "sets" };
type ExitNode = Common & {
  kind: "outbound";
  tag: string;
  config: Entity;
  area: "exit";
  group: boolean;
  choice: Choice | null;
  members: Array<Member>;
};
type ServerNode = Common & { kind: "dns-server"; tag: string; config: DnsServer; section: "dns"; path: Path; area: "dns" };
type MissingNode = Common & { kind: "missing"; tag: string; area: "exit" | "dns" };
type ActionNode = Common & {
  kind: "action";
  section: Section;
  path: Path;
  rule: Rule;
  tag: string;
  detail: string;
  area: "exit" | "dns";
  users: Array<number>;
};
type RuleNode = Common & {
  kind: "rule";
  section: Section;
  path: Path;
  index: number;
  rule: Rule;
  action: string;
  continuing: boolean;
  to: string | null;
  edgeKind: EdgeKind;
  area?: undefined;
};
type FinalNode = Common & {
  kind: "final";
  section: Section;
  auto: boolean;
  title: string;
  to: string | null;
  index?: undefined;
  area?: undefined;
};
type CardNode = InboundNode | SetNode | ExitNode | ServerNode | MissingNode | ActionNode;
export type GraphNode = CardNode | RuleNode | FinalNode;
type Linked = Pick<Common, "dependencies" | "unresolved">;
type Unlinked<N> = N extends GraphNode ? Omit<N, "dependencies" | "unresolved"> & { dependencies?: Array<string> } : never;
export type FoundObject = { id: string; path: string; value: string };
/** `node` without a card of its own is a component as the server gave it. */
export type Selection = { node: GraphNode | Component; found: FoundObject | null };
export const zoomLabel = box("100%");
export const graphMax = box(false);
export const selection = box<Selection | null>(null);
/** The text in the form of the selected object, apart from what the server sends: `base` is what it was started from. */
export const form = box<{ id: string | null; base: string; text: string }>({ id: null, base: "", text: "" });
export const formDirty = (): boolean => !!selection.v && form.v.text.trim() !== form.v.base.trim();
/** What is looked for in the graph: the text, the ids found in the order they stand, and the current one. */
export const search = box<{ text: string; hits: Array<string>; at: number }>({ text: "", hits: [], at: -1 });
let graphSelected: string | null = null,
  fresh: string | null = null,
  freshText: string | undefined = "";

// The section with the graph or its source in view; edges are measured only when it is shown.
export function openConfig(source: boolean): void {
  if (source) {
    maximizeGraph(false);
  }
  const was = sourceMode.v;
  sourceMode.set(source);
  view.set("config");
  flush();
  if (was !== source) {
    nav.moved(true);
  }
  if (!source && graphView.stale) {
    drawEdges();
  }
}

// `dns.listen` puts rules of its own before those of the file, so a rule has two numbers: its place
// in the YAML and its place in the router's list, which traces and events name.
export const yamlIndex = (id: string, objects: Objects | undefined = model.v?.objects): number | null => {
  const m = /\.rules\[(\d+)\]$/.exec(objects?.[id]?.path || "");
  return m ? +m[1] : null;
};
/** «№ 4 в YAML · 7 в трассе» of the rule the router counts as `index`. */
export function ruleNumbers(section: string, index: number, objects: Objects | undefined = model.v?.objects): string {
  return placeText(yamlIndex(`${section}.rules[${index}]`, objects), index);
}
const usersText = (n: ActionNode) => {
  const own = n.users.map((i) => yamlIndex(`${n.section}.rules[${i}]`));
  return [own.includes(null) ? "dns.listen" : "", own.filter((i) => i !== null).join(", ")].filter(Boolean).join(", ");
};

type GraphState = {
  x: number;
  y: number;
  scale: number;
  width: number;
  height: number;
  nodes: Map<string, GraphNode>;
  rows: Array<RuleNode | FinalNode>;
  edges: Array<Edge>;
  el: Map<string | undefined, HTMLElement>;
  fitted: boolean;
  whole: boolean;
  stale: boolean;
  expanded: boolean;
  signature: string;
  open: Set<string>;
  foldY: Map<string, number>;
  quiet: number;
  folded: Set<string>;
  moved?: boolean;
  manualZoom?: boolean;
  reordered?: boolean;
};
// The API graph describes reload dependencies. This view lays configured objects out in
// three columns (inputs, rules, outputs) without changing that graph or the runtime router.
export const graphView: GraphState = {
  x: 0,
  y: 0,
  scale: 1,
  width: 0,
  height: 0,
  nodes: new Map(),
  rows: [],
  edges: [],
  el: new Map(),
  fitted: false,
  whole: false,
  stale: true,
  expanded: false,
  signature: "",
  open: new Set(),
  foldY: new Map(),
  quiet: 0,
  folded: new Set(),
};
export const graphNode = (id: string | null | undefined): GraphNode | undefined => graphView.nodes.get(id ?? "");
export const graphNodeExists = (id: string): boolean => !!graphNode(id) || !!model.v?.graph.some((n) => n.id === id);
export const GROUP_TYPES = ["group"];
// A group a person chooses in: no rank, or `manual` with or without a default.
const isManual = (c: Entity) => !c.rank || c.rank === "manual" || (typeof c.rank === "object" && !!c.rank.manual);
const groupDefault = (c: Entity) => (typeof c.rank === "object" && c.rank.manual?.default) || c.members?.[0] || "";
export const rankName = (c: Entity): string => (!c.rank ? "manual" : typeof c.rank === "string" ? c.rank : Object.keys(c.rank)[0]);
export const CONTINUING = { route: ["sniff", "resolve", "route-options"], dns: ["evaluate", "route-options"] };
const TERMINAL_ACTIONS = new Set(["reject", "predefined", "respond"]);
const COL_W = 150,
  MIN_GAP = 28,
  LANE = 8,
  STACK_GAP = 22,
  FOLD_AT = 8,
  MEMBERS_SHOWN = 5;
// Endpoints (wireguard) are routed to like outbounds.
export const exits = (cfg: Pick<ConfigView, "outbounds" | "endpoints"> | undefined): Array<Entity> => [
  ...(cfg?.outbounds || []),
  ...(cfg?.endpoints || []),
];
function outboundConfig(node: ExitNode) {
  return exits(model.v?.config).find((o, i) => (o.tag || String(i)) === node.tag);
}
const ruleActionFields = new Set([
  "action",
  "outbound",
  "server",
  "server_name",
  "method",
  "no_drop",
  "sniffer",
  "timeout",
  "override_destination",
  "strategy",
  "disable_cache",
  "disable_optimistic_cache",
  "rewrite_ttl",
  "client_subnet",
  "remove_client_subnet",
  "rcode",
  "answer",
  "ns",
  "extra",
  "tag",
  "race",
  "speculative",
  "fallback_delay",
  "udp",
  "tls",
  "interfaces",
  "override_address",
  "override_port",
]);
function ruleFields(rule: Rule) {
  return Object.entries(rule).filter(
    ([k, v]) =>
      !ruleActionFields.has(k) &&
      !["type", "mode", "rules", "invert"].includes(k) &&
      v !== false &&
      v !== null &&
      v !== undefined &&
      (!Array.isArray(v) || v.length),
  );
}
const valueText = (v: JsonValue | undefined) =>
  list(v)
    .map((x) => (typeof x === "object" ? JSON.stringify(x) : x))
    .join(", ");
function ruleCondition(rule: Rule): string {
  if (rule.type === "logical") {
    const children = (rule.rules || []).map((r) => "(" + ruleCondition(r) + ")");
    return (rule.invert ? "NOT " : "") + (children.join(rule.mode === "and" ? " AND " : " OR ") || T("Любое"));
  }
  const summary = ruleFields(rule)
    .map(([k, v]) => `${k}: ${valueText(v)}`)
    .join(" · ");
  return (rule.invert ? "NOT " : "") + (summary || T("Любое"));
}
function conditionHtml(rule: Rule) {
  if (rule.type === "logical") {
    return `${rule.invert ? "NOT " : ""}<span class="k">logical</span> ${esc((rule.mode || "and").toUpperCase())} · ${(rule.rules || []).length} ${T("условий")}`;
  }
  const fields = ruleFields(rule);
  if (!fields.length) {
    return T('<span class="k">любое</span>');
  }
  return (
    (rule.invert ? "NOT " : "") +
    fields.map(([k, v]) => `<span class="k">${esc(k)}</span> ${esc(valueText(v))}`).join(' <span class="k">·</span> ')
  );
}
export function dnsServerType(config: DnsServer | undefined): string {
  return config?.type || (config?.address === "fakeip" ? "fakeip" : config?.address?.split("://")[0]) || "dns";
}
function groupChoices(node: ExitNode): Choice | null {
  const config = outboundConfig(node);
  if (!config || !GROUP_TYPES.includes(config.type)) {
    return null;
  }
  // A draft that leaves the members alone does not hide what the group does now.
  const running = snap.v?.groups.find((g) => g.tag === node.tag),
    live = running?.members.join("\n") === (config.members || []).join("\n") ? running : null;
  const selected = groupDefault(config),
    configured = isManual(config) && selected ? [selected] : [];
  const chosen = (network: "tcp" | "udp") => (live ? live.chosen?.[network] || [live[network]].filter(Boolean) : configured);
  return { config, live, tcp: chosen("tcp"), udp: chosen("udp") };
}
// Whether a member takes connections now, and for which network when only for one.
function memberState(choice: Choice | null, tag: string): Pick<Member, "kind" | "net"> {
  const tcp = !!choice?.tcp.includes(tag),
    udp = !!choice?.udp.includes(tag);
  return { kind: tcp || udp ? "sel" : "cand", net: tcp === udp ? "" : tcp ? "TCP" : "UDP" };
}
// Who dials through an exit besides rules and groups: chains, DNS servers, rule-sets, subscriptions, lists.
function neededBy(nodes: Map<string, GraphNode>, { subscriptions, adblock }: ConfigView) {
  const out = new Map<string, Array<string>>(),
    add = (tag: string, who: string) => {
      const id = `outbound[${tag}]`;
      if (nodes.has(id)) {
        out.set(id, [...(out.get(id) || []), who]);
      }
    };
  for (const n of nodes.values()) {
    if (n.kind === "outbound" && n.config.detour) {
      add(n.config.detour, T`${n.tag} (detour)`);
    }
    if (n.kind === "outbound" && n.config.listen_port) {
      add(n.tag, T("клиенты WireGuard"));
    }
    if (n.kind === "dns-server" && n.config.dial?.detour) {
      add(n.config.dial.detour, T`DNS ${n.tag}`);
    }
    if (n.kind === "rule-set" && n.config.download_detour) {
      add(n.config.download_detour, T`rule set ${n.tag}`);
    }
  }
  for (const [name, s] of Object.entries(subscriptions || {})) {
    if (s.remote?.via) {
      add(s.remote.via, T`подписка ${name}`);
    }
  }
  for (const kind of ["lists", "allow_lists"] as const) {
    for (const [name, l] of Object.entries(adblock?.[kind] || {})) {
      if (l.via) {
        add(l.via, T`список ${name}`);
      }
    }
  }
  return out;
}
// A large group shows its chosen members first and at most MEMBERS_SHOWN of them until opened.
function foldMembers(n: ExitNode) {
  const order = [...n.members.filter((m) => m.kind === "sel"), ...n.members.filter((m) => m.kind !== "sel")];
  const shown = new Set(n.members.length <= MEMBERS_SHOWN || graphView.open.has(n.tag) ? order : order.slice(0, MEMBERS_SHOWN));
  for (const m of n.members) {
    m.folded = !shown.has(m);
  }
  return order.filter((m) => shown.has(m));
}

const isGroup = (n: GraphNode | undefined): n is ExitNode & { group: true } => n?.kind === "outbound" && n.group;
const membersOf = (n: GraphNode) => (n.kind === "outbound" ? n.members : []);
const delaysOf = (choice: Choice | null) => new Map((choice?.live?.delays || []).map((d) => [d.tag, d.ms]));
const NOTHING: ConfigView = { inbounds: [], outbounds: [], endpoints: [] };
function buildModel() {
  const cfg = model.v?.config || NOTHING,
    backend = new Map((model.v?.graph || []).map((n) => [n.id, n]));
  const nodes = new Map<string, GraphNode>(),
    rows: Array<RuleNode | FinalNode> = [],
    edges: Array<Edge> = [];
  const linked = <N extends Unlinked<GraphNode>>(n: N): N & Linked => ({ dependencies: [], unresolved: [], ...backend.get(n.id), ...n });
  const add = (n: Unlinked<CardNode>) => {
    nodes.set(n.id, linked(n));
  };
  const addRow = (n: RuleNode | FinalNode) => {
    nodes.set(n.id, n);
    rows.push(n);
  };
  for (const [i, c] of (cfg.inbounds || []).entries()) {
    add({ id: `inbound[${c.tag || i}]`, kind: "inbound", tag: c.tag || String(i), config: c, area: "in" });
  }
  for (const [i, c] of (cfg.route?.rule_set || []).entries()) {
    add({ id: `rule-set[${c.tag || i}]`, kind: "rule-set", tag: c.tag || String(i), config: c, area: "sets" });
  }
  for (const [i, c] of exits(cfg).entries()) {
    add({
      id: `outbound[${c.tag || i}]`,
      kind: "outbound",
      tag: c.tag || String(i),
      config: c,
      area: "exit",
      group: GROUP_TYPES.includes(c.type),
      choice: null,
      members: [],
    });
  }
  for (const [i, c] of (cfg.dns?.servers || []).entries()) {
    add({
      id: `dns-server[${c.tag || i}]`,
      kind: "dns-server",
      tag: c.tag || String(i),
      config: c,
      section: "dns",
      path: ["servers", i],
      area: "dns",
    });
  }
  const missing = (area: "exit" | "dns", tag: string) => {
    const id = `${area === "dns" ? "missing-dns" : "missing"}[${tag}]`;
    if (!nodes.has(id)) {
      add({ id, kind: "missing", tag, area });
    }
    return id;
  };
  const outTarget = (tag: string) => (nodes.has(`outbound[${tag}]`) ? `outbound[${tag}]` : missing("exit", tag));
  const dnsTarget = (tag: string) => (nodes.has(`dns-server[${tag}]`) ? `dns-server[${tag}]` : missing("dns", tag));
  // One card per distinct action with its parameters: reject and reject·drop stay apart.
  const actions = new Map<string, ActionNode>();
  const actionTarget = (section: Section, rule: Rule, action: string, i: number) => {
    const params = Object.entries(rule).filter(([k]) => ruleActionFields.has(k) && k !== "outbound" && k !== "server");
    const key = section + JSON.stringify(params);
    let node = actions.get(key);
    if (!node) {
      node = linked({
        id: `${section}.action[${i}]`,
        kind: "action" as const,
        section,
        path: ["rules", i],
        rule,
        tag: action,
        detail: rule.method || rule.rcode || "",
        area: section === "dns" ? ("dns" as const) : ("exit" as const),
        users: [],
      });
      actions.set(key, node);
      nodes.set(node.id, node);
    }
    node.users.push(i);
    return node.id;
  };
  const defaults = {
    route: cfg.route?.final || (cfg.outbounds?.[0] && (cfg.outbounds[0].tag || "0")),
    dns: cfg.dns?.final || (cfg.dns?.servers?.[0] && (cfg.dns.servers[0].tag || "0")),
  };
  for (const section of ["route", "dns"] as const) {
    if (!backend.has(section)) {
      continue;
    } // Do not manufacture implicit config sections.
    const config: { final?: string; rules?: Array<Rule> } = cfg[section] || {},
      target = section === "dns" ? dnsTarget : outTarget;
    for (const [i, rule] of (config.rules || []).entries()) {
      const action = rule.action || "route",
        id = `${section}.rules[${i}]`;
      let to: string | null = null,
        kind: EdgeKind = section === "dns" ? "dns" : "route";
      if (action === "hijack-dns") {
        to = backend.has("dns") ? "dns-entry" : null;
        kind = "dns";
      } else if (["route", "bypass", "evaluate"].includes(action)) {
        to = target((section === "dns" ? rule.server || defaults.dns : rule.outbound || defaults.route) ?? "");
      } else if (TERMINAL_ACTIONS.has(action)) {
        to = actionTarget(section, rule, action, i);
        if (action === "reject") {
          kind = "reject";
        }
      }
      const references: Array<string> = [];
      const collect = (r: Rule) => {
        references.push(...list(r.rule_set).map((tag) => `rule-set[${tag}]`));
        for (const child of r.rules || []) {
          collect(child);
        }
      };
      collect(rule);
      addRow(
        linked({
          id,
          kind: "rule" as const,
          section,
          path: ["rules", i],
          index: i,
          rule,
          action,
          continuing: CONTINUING[section].includes(action),
          to,
          edgeKind: kind,
          dependencies: [...new Set([...references, ...(to && to !== "dns-entry" ? [to] : [])])],
        }),
      );
      if (to) {
        edges.push({ from: id, to, kind });
      }
    }
    const id = `${section}.final`,
      selected = defaults[section],
      to = selected ? target(selected) : null;
    addRow(
      linked({
        id,
        kind: "final" as const,
        section,
        auto: !config.final,
        title: selected || (section === "route" ? "direct" : T("авто")),
        to,
        dependencies: to ? [to] : [],
      }),
    );
    if (to) {
      edges.push({ from: id, to, kind: "final" });
    }
  }
  const firstRoute = rows.find((r) => r.section === "route");
  for (const n of nodes.values()) {
    if (n.kind === "inbound") {
      const to = firstRoute ? firstRoute.id : defaults.route ? outTarget(defaults.route) : null;
      if (to) {
        edges.push({ from: n.id, to, kind: "input" });
      }
    }
  }
  // Group members: the live (or configured) choice is drawn, the rest stay chips. Layout
  // uses only the configured default, so a live selection moves links, never cards.
  for (const n of nodes.values()) {
    if (isGroup(n)) {
      const choice = groupChoices(n),
        delays = delaysOf(choice);
      const configured = isManual(n.config) ? groupDefault(n.config) : "";
      n.choice = choice;
      n.members = (n.config.members || []).map((tag) => ({
        tag,
        to: outTarget(tag),
        weak: tag !== configured,
        ...memberState(choice, tag),
        ms: delays.get(tag),
      }));
      foldMembers(n);
    }
  }
  const ruleTargets = new Set(edges.map((e) => e.to)),
    referenced = new Set(ruleTargets),
    needs = neededBy(nodes, cfg);
  for (const n of nodes.values()) {
    if (n.kind === "outbound" && nodes.has(`outbound[${n.config.detour}]`)) {
      edges.push({ from: n.id, to: `outbound[${n.config.detour}]`, kind: "detour" });
    }
  }
  for (const n of nodes.values()) {
    for (const m of membersOf(n)) {
      referenced.add(m.to);
    }
  }
  for (const n of nodes.values()) {
    n.needs = needs.get(n.id) || [];
    n.alone = n.area === "exit" && n.kind !== "action" && !referenced.has(n.id);
    n.unused = n.alone && !n.needs.length;
  }
  // Large subscriptions: leaves no rule targets and no group selects fold into one card.
  const selected = new Set(
    [...nodes.values()].flatMap((n) =>
      membersOf(n)
        .filter((m) => m.kind === "sel")
        .map((m) => m.to),
    ),
  );
  const quiet = [...nodes.values()].filter(
    (n) => n.kind === "outbound" && !n.group && !ruleTargets.has(n.id) && !selected.has(n.id) && !n.needs?.length,
  );
  graphView.quiet = quiet.length;
  graphView.folded =
    !graphView.expanded && quiet.length > FOLD_AT
      ? new Set(
          quiet.flatMap((n) =>
            n.id === fresh || n.id === graphSelected || (search.v.text && nodeText(n).includes(search.v.text)) ? [] : [n.id],
          ),
        )
      : new Set();
  graphView.nodes = nodes;
  graphView.rows = rows;
  graphView.edges = edges;
}

// A server of a subscription is shown without the name of its subscription, which stands beside it.
const shortName = (tag: string, owner: string | null | undefined) =>
  visible(owner && tag.startsWith(owner + "/") ? tag.slice(owner.length + 1) : tag);
const msText = (v: number | null | undefined) => (absent(v) ? "—" : ms(v));
function cardHtml(n: Exclude<CardNode, SetNode>): string {
  const name = visible(n.tag),
    attrs = `data-node="${esc(n.id)}" title="${esc(name)}" class="gcard`;
  const line = (title: string, type: string) =>
    `<span class="gline"><b>${esc(shortName(title, n.subscription))}</b><span class="t">${esc(type)}</span></span>`;
  const chip = (text: string, ref: string, cls = "dep", title = "") =>
    `<span class="chip ${cls}"${ref ? ` data-ref="${esc(ref)}"` : ""} title="${esc(title || visible(text))}"><span class="nm">${esc(visible(text))}</span></span>`;
  const invalid = n.unresolved.length ? " invalid" : "";
  if (n.kind === "inbound") {
    const c = n.config;
    return `<button ${attrs} inbound${invalid}">${line(n.tag, c.type || "")}<span class="t">${esc(c.listen_port ? `${!c.listen || c.listen === "::" ? "" : c.listen}:${c.listen_port}` : "")}${c.network ? " · " + esc(list(c.network).join(", ")) : ""}</span></button>`;
  }
  if (n.kind === "missing") {
    return `<button ${attrs} missing invalid">${line(n.tag, T("не найден"))}</button>`;
  }
  if (n.kind === "action") {
    return `<button ${attrs} action${n.tag === "reject" ? " reject" : ""}">${line(n.tag, n.detail)}<span class="t" title="${esc(usersText(n))}">${T("правила")} ${esc(usersText(n))}</span></button>`;
  }
  const c = n.config;
  if (n.kind === "dns-server") {
    const type = dnsServerType(n.config),
      chips: Array<string> = [];
    const dial = n.config.dial || {};
    if (dial.detour) {
      chips.push(chip("detour: " + dial.detour, `outbound[${dial.detour}]`));
    }
    if (dial.domain_resolver) {
      chips.push(
        chip("resolver: " + (typeof dial.domain_resolver === "string" ? dial.domain_resolver : (dial.domain_resolver.server ?? "")), ""),
      );
    }
    if (type === "fakeip") {
      for (const i of graphView.nodes.values()) {
        if (i.kind === "inbound" && ["tproxy", "tun", "redirect"].includes(i.config.type)) {
          chips.push(chip(T`домен → route.rules (${i.tag})`, i.id, "dep", T("FakeIP восстанавливает домен до route.rules")));
        }
      }
    }
    const where =
      type === "fakeip"
        ? [n.config.inet4_range, n.config.inet6_range].filter(Boolean).join(" · ")
        : n.config.server || n.config.address || "";
    return `<button ${attrs} dnss${invalid}">${line(n.tag, type + (where ? " · " + where : ""))}${chips.length ? `<span class="chips">${chips.join("")}</span>` : ""}</button>`;
  }
  if (isGroup(n)) {
    const shown = foldMembers(n),
      folded = n.members.filter((m) => m.folded),
      open = graphView.open.has(n.tag);
    const chips = shown.map(
      (m) =>
        `<span class="chip${m.kind === "sel" ? " on" : ""}" data-ref="${esc(m.to)}" data-member="${esc(m.tag)}" title="${esc(visible(m.tag))} · ${m.kind === "sel" ? T("выбран") : T("кандидат")}"><span class="nm">${esc(shortName(m.tag, n.tag))}</span>${m.ms !== undefined ? `<span class="ms">${msText(m.ms)}</span>` : ""}${m.net ? `<span class="nm">· ${m.net}</span>` : ""}</span>`,
    );
    const pending = n.choice && !n.choice.tcp.length && !n.choice.udp.length ? T('<span class="t">выбор не определён</span>') : "";
    // A button may not hold a button: the toggle is laid over the space the card keeps for it.
    const fold =
      n.members.length > MEMBERS_SHOWN
        ? `<button type="button" class="gfold" data-fold="${esc(n.tag)}" aria-expanded="${open}" ${open ? `aria-label="${T("Свернуть участников группы")} ${esc(n.tag)}">${T("свернуть")}` : `aria-label="${T("Ещё")} ${folded.length} ${T("участников группы")} ${esc(n.tag)}" title="${esc(visible(folded.map((m) => m.tag).join(", ")))}">${T("ещё")} ${folded.length}`}</button>`
        : "";
    return `<button ${attrs} group${fold ? " folds" : ""}${n.unused ? " unused" : ""}${invalid}">${line(n.tag, RANKS[rankName(n.config)] || rankName(n.config))}${pending}<span class="chips">${chips.join("")}</span></button>${fold}`;
  }
  const where = c.server ? `${c.server}${c.server_port ? ":" + c.server_port : ""}` : "";
  const chips: Array<string> = [];
  if (n.subscription) {
    chips.push(chip(T("подписка: ") + n.subscription, "", "dep", T("Сервер подписки: состав меняется при обновлении")));
  }
  if (c.detour) {
    chips.push(chip("detour: " + c.detour, `outbound[${c.detour}]`));
  }
  const detour = chips.length ? `<span class="chips">${chips.join("")}</span>` : "";
  const why = n.unused ? T("не используется") : n.alone ? T("нужен: ") + (n.needs ?? []).join(", ") : "";
  return `<button ${attrs} leaf${n.unused ? " unused" : ""}${invalid}">${line(n.tag, c.type || n.kind)}${where ? `<span class="t">${esc(where)}</span>` : ""}${why ? `<span class="t" title="${esc(why)}">${esc(why)}</span>` : ""}${detour}</button>`;
}
function rowHtml(n: RuleNode | FinalNode): string {
  const own = yamlIndex(n.id),
    service = n.kind === "rule" && own === null,
    still = !!snap.v?.demo || service;
  if (n.kind === "final") {
    return `<button class="grow final${n.to ? "" : " noport"}" data-node="${esc(n.id)}"><span class="gi">∗</span><span class="gc"><span class="k">final — ${n.section === "dns" ? T("резолвер по умолчанию") : T("всё остальное")}</span></span><span class="pill">${esc(n.title)}${n.auto ? T(" · авто") : ""}</span></button>`;
  }
  const pill =
    n.continuing && !n.to
      ? `<span class="pill cont">${esc(n.action)} ↓</span>`
      : n.action === "hijack-dns"
        ? '<span class="pill dns">hijack-dns</span>'
        : n.edgeKind === "reject"
          ? `<span class="pill rej">reject${n.rule.method ? " · " + esc(n.rule.method) : ""}</span>`
          : TERMINAL_ACTIONS.has(n.action)
            ? `<span class="pill">${esc(n.action)}</span>`
            : `<span class="pill" title="${esc(graphNode(n.to)?.tag || "")}">${esc(graphNode(n.to)?.tag || "")}${n.continuing ? " ↓" : ""}</span>`;
  const cls = [
    "grow",
    service ? "service" : "",
    n.to ? "" : "noport",
    n.action === "hijack-dns" ? "toleft" : "",
    graphNode(n.to)?.kind === "missing" ? "invalid" : "",
  ]
    .filter(Boolean)
    .join(" ");
  return `<button class="${cls}" data-node="${esc(n.id)}" title="${esc(ruleNumbers(n.section, n.index) + "\n" + ruleCondition(n.rule))}"><span class="gi${still ? "" : " grip"}"${still ? "" : ' title="' + T("Перетащите, чтобы изменить порядок") + '"'}>${service ? "·" : String(own)}</span><span class="gc">${service ? `<span class="svc">${T("из dns.listen")}</span> ` : ""}${conditionHtml(n.rule)}</span>${pill}</button>`;
}
/** Draws the graph anew. `keepView` holds the scale and the place, `live` — the open card: only the groups' choice changed. */
export function renderGraph(keepView = false, live = false): void {
  const world = $("graph-world");
  if (!model.v?.graph || !world) {
    return;
  }
  const focused = document.activeElement?.closest<HTMLElement>("#graph-world [data-node],#graph-world .gfold"),
    at =
      focused &&
      (focused.dataset.node
        ? `[data-node="${CSS.escape(focused.dataset.node)}"]`
        : `[data-fold="${CSS.escape(focused.dataset.fold ?? "")}"]`);
  // When the groups change by themselves, what a person is at stays where it was on screen.
  const held = live ? (!sure($("gpop")).hidden && world.querySelector<HTMLElement>(".open")) || focused : null,
    was = held && !held.matches(".gfold") && held.getBoundingClientRect(),
    heldId = held?.dataset.node;
  if (!live) {
    closeGraphPopover();
  }
  const place = graphSelected;
  followRule();
  if (fresh && model.v.objects[fresh]?.text !== freshText) {
    fresh = null;
  }
  buildModel();
  const all = [...graphView.nodes.values()],
    cards = all.filter((n) => n.kind !== "rule" && n.kind !== "final" && n.kind !== "rule-set");
  const of = (area: CardNode["area"]) => cards.filter((n) => n.area === area && !graphView.folded.has(n.id));
  const rows = (section: Section) => graphView.rows.filter((r) => r.section === section);
  const block = (cls: string, title: string, note: string, body: string) =>
    `<section class="gblock ${cls}"><header><b>${title}</b><span>${note}</span><span class="draft" hidden>${T("порядок изменён · черновик")}</span></header>${body}</section>`;
  const exit: Array<Exclude<CardNode, SetNode> | { id: string; kind: "more" }> = of("exit"),
    dnsOut = of("dns"),
    inputs = of("in"),
    sets = all.filter((n) => n.kind === "rule-set");
  if (graphView.folded.size || (graphView.expanded && graphView.quiet > FOLD_AT)) {
    exit.push({ id: "exit.more", kind: "more" });
  }
  const parts: Array<string> = [];
  if (inputs.length || sets.length) {
    parts.push(
      `<div class="gcol1">${inputs.length ? block("gb-in", T("Входы"), String(inputs.length), inputs.map(cardHtml).join("")) : ""}${sets.length ? block("gb-sets", "Rule sets", String(sets.length), `<div class="gsets">${sets.map((n) => `<button class="gset" data-node="${esc(n.id)}">${esc(n.tag)}${n.config.type === "remote" ? '<span class="rem" title="remote">↓</span>' : ""}</button>`).join("")}</div>`) : ""}</div>`,
    );
  }
  for (const section of ["route", "dns"] as const) {
    const r = rows(section);
    if (!r.length) {
      continue;
    }
    const own = r.filter((n) => n.kind === "rule" && yamlIndex(n.id) !== null).length,
      extra = r.length - 1 - own;
    const count = counted(own, T("правило"), T("правила"), T("правил")) + (extra ? T` + ${extra} из dns.listen` : "");
    const finalRow = r.at(-1),
      final = finalRow?.kind === "final" ? finalRow.title : "";
    parts.push(
      block(
        `gb-${section}`,
        `${section}.rules`,
        `${count} · final → ${esc(final)}`,
        `<div class="grows" data-section="${section}">${r.map(rowHtml).join("")}</div>`,
      ),
    );
  }
  if (exit.length) {
    parts.push(
      block(
        "gb-exit",
        T("Выходы"),
        String(exit.length),
        `<div class="xarea">${exit.map((n) => (n.kind === "more" ? `<button class="gcard leaf more" data-node="exit.more" aria-expanded="${!graphView.folded.size}"><b>${graphView.folded.size ? `${T("ещё")} ${counted(graphView.folded.size, T("выход"), T("выхода"), T("выходов"))}` : T("свернуть")}</b><span class="t">${graphView.folded.size ? T("не выбраны и без правил · показать") : T("выходы без правил")}</span></button>` : cardHtml(n))).join("")}</div>`,
      ),
    );
  }
  const dnsOrder = (n: { id: string }) =>
    Math.min(
      ...graphView.edges
        .filter((e) => e.to === n.id)
        .map((e) => {
          const from = graphNode(e.from);
          return from?.kind === "rule" ? from.index : 1e3;
        }),
      1e3,
    );
  if (dnsOut.length) {
    parts.push(
      block(
        "gb-dsrv",
        T("DNS-серверы"),
        "dns.upstreams · " + cards.filter((n) => n.kind === "dns-server").length,
        dnsOut
          .sort((a, b) => (a.kind === "action" ? -1 : 0) - (b.kind === "action" ? -1 : 0) || dnsOrder(a) - dnsOrder(b))
          .map(cardHtml)
          .join(""),
      ),
    );
  }
  world.innerHTML = `<span class="ghead gh-in">${T("Вход")}</span><span class="ghead gh-rules">${T("Правила")}</span><span class="ghead gh-exit">${T("Выход")}</span>${parts.join("")}`;
  if (!graphView.nodes.size) {
    world.innerHTML = "";
  }
  graphView.el = new Map([...world.querySelectorAll<HTMLElement>("[data-node]")].map((e) => [e.dataset.node, e]));
  // Corridor between rules and outputs widens with the number of distinct targets.
  const targets = new Set(graphView.edges.filter((e) => e.kind !== "detour" && graphNode(e.to)?.area === "exit").map((e) => e.to));
  world.style.gridTemplateColumns = `220px 104px 380px ${Math.max(110, 40 + 10 * targets.size)}px auto`;
  graphView.fitted = keepView && graphView.fitted;
  graphView.signature = groupSignature();
  graphView.stale = true;
  if (graphSelected && graphNodeExists(graphSelected)) {
    selectObject(graphSelected);
  } else if (graphSelected && !formDirty()) {
    clearSelection();
  }
  if (place !== graphSelected) {
    flush();
    nav.moved();
  }
  transformGraph();
  drawEdges();
  markSearch();
  const now = was && graphView.el.get(heldId)?.getBoundingClientRect();
  if (now && (now.left !== was.left || now.top !== was.top)) {
    graphView.x += was.left - now.left;
    graphView.y += was.top - now.top;
    graphView.moved = true;
    transformGraph();
  }
  if (live) {
    const pop = sure($("gpop"));
    if (!pop.hidden) {
      graphView.el.get(pop.dataset.node)?.classList.add("open");
      placePopover();
    }
  }
  if (at && !focused?.isConnected) {
    restoring = true;
    world.querySelector<HTMLElement>(at)?.focus({ preventScroll: true });
    restoring = false;
  }
}
let restoring = false;
// A rule is named by its place in the list: when the list changed, the selected one is found by its text.
function followRule() {
  const section = /^(route|dns)\.rules\[(\d+)\]$/.exec(graphSelected || "");
  if (!section) {
    return;
  }
  const objects = sure(model.v).objects,
    base = form.v.base.trim(),
    text = (id: string) => objects[id]?.text.trim();
  if (text(section[0]) === base) {
    return;
  }
  const away = (id: string) => Math.abs(Number(/\d+/.exec(id)?.[0]) - Number(section[2]));
  const same = Object.keys(objects)
    .filter((id) => id.startsWith(section[1] + ".rules[") && text(id) === base)
    .sort((a, b) => away(a) - away(b))
    .at(0);
  if (same) {
    graphSelected = same;
    form.v.id = same;
  } else if (!formDirty()) {
    clearSelection();
  }
}
function groupSignature() {
  return JSON.stringify(
    [...graphView.nodes.values()].flatMap((n) =>
      isGroup(n) ? [n.members.map((m) => [m.tag, m.kind, m.net, m.folded, m.ms === undefined])] : [],
    ),
  );
}
// Live group choices and delays change chips and edges, not the configuration.
export function updateGraphGroups() {
  if (!$("graph-world") || !model.v?.config || !graphView.nodes.size) {
    return;
  }
  for (const n of graphView.nodes.values()) {
    if (isGroup(n)) {
      const choice = groupChoices(n),
        delays = delaysOf(choice);
      n.members = n.members.map((m) => ({ ...m, ...memberState(choice, m.tag), ms: delays.get(m.tag) }));
      foldMembers(n);
    }
  }
  if (groupSignature() !== graphView.signature) {
    renderGraph(true, true);
  } else {
    for (const n of graphView.nodes.values()) {
      if (isGroup(n)) {
        for (const chip of graphView.el.get(n.id)?.querySelectorAll<HTMLElement>("[data-member]") || []) {
          const v = chip.querySelector(".ms"),
            m = v && n.members.find((m) => m.tag === chip.dataset.member),
            text = m && msText(m.ms);
          if (v && text && v.textContent !== text) {
            v.textContent = text;
          }
        }
      }
    }
  }
  const pop = sure($("gpop"));
  if (!pop.hidden && pop.querySelector(".gstate")) {
    fillState(pop);
  }
}

type Point = [x: number, y: number];
type Line = { bus: string; kind: EdgeKind; pts: Array<Point> };
type DrawnLine = Line & { src: string; tgt: string; folded?: boolean };
type Segment = { bus: string; a: Point; b: Point };
type Crossing = { h: Segment; x: number };
/** One step of a link through a corridor, from (sx, sy) to (tx, ty). */
type Hop = {
  bus: string;
  kind: EdgeKind;
  src: string;
  tgt: string;
  sx: number;
  sy: number;
  tx: number;
  ty: number;
  lane: number;
  pts: Array<Point>;
};
type Dot = { x: number; y: number; kind: EdgeKind; src: string; tgt: string };
type Link = {
  src: string;
  tgt: string;
  kind: EdgeKind;
  from: number;
  weak: boolean;
  stacked?: boolean;
  folded?: boolean;
  chain: Array<string>;
  hops: Array<{ pts: Array<Point> }>;
};
type Near = { id: string; soft: boolean };
/** A card, or the place a link takes in a column it passes by. */
type Item = {
  id: string;
  col: number;
  h: number;
  card?: HTMLElement;
  dummy?: boolean;
  soft?: boolean;
  preds: Array<Near>;
  succs: Array<Near>;
  order: number;
  off: number;
  top: number;
  l: number;
  r: number;
};
type Unit = { col: number; ms: Array<Item>; h: number; dummy?: boolean; soft?: boolean; order: number; key: number | null; top: number };
type Layout = {
  items: Map<string, Item>;
  edges: Array<Link>;
  y: Map<string, number>;
  cols: number;
  colX: Array<number>;
  cyclic: Set<string>;
  areaL: number;
  width: number;
  height: number;
  tunnels: Array<Edge>;
};
// Geometry is measured from the DOM in world units (the world is CSS-scaled).
function rel(el: Element) {
  const r = el.getBoundingClientRect(),
    w = sure($("graph-world")).getBoundingClientRect(),
    s = graphView.scale;
  return {
    l: (r.left - w.left) / s,
    t: (r.top - w.top) / s,
    r: (r.right - w.left) / s,
    b: (r.bottom - w.top) / s,
    cy: ((r.top + r.bottom) / 2 - w.top) / s,
  };
}
function segmentsOf(lines: Array<Pick<Line, "bus" | "pts">>) {
  const segs: Array<Segment> = [];
  for (const L of lines) {
    for (let i = 0; i < L.pts.length - 1; i++) {
      segs.push({ bus: L.bus, a: L.pts[i], b: L.pts[i + 1] });
    }
  }
  return segs;
}
// Horizontal segments that pass over another bus's vertical segment get a line jump.
function crossings(segs: Array<Segment>) {
  const out: Array<Crossing> = [];
  for (const h of segs) {
    if (h.a[1] !== h.b[1]) {
      continue;
    }
    const y = h.a[1],
      x1 = Math.min(h.a[0], h.b[0]),
      x2 = Math.max(h.a[0], h.b[0]);
    for (const v of segs) {
      if (v.bus === h.bus || v.a[0] !== v.b[0]) {
        continue;
      }
      const x = v.a[0],
        y1 = Math.min(v.a[1], v.b[1]),
        y2 = Math.max(v.a[1], v.b[1]);
      if (x > x1 + 8 && x < x2 - 8 && y > y1 + 1 && y < y2 - 1) {
        out.push({ h, x });
      }
    }
  }
  return out;
}
type Bus = { bus: string; ty: number; hops: Array<Hop> };
// One vertical corridor [xL, xR]: hops to the same target share a lane (bus); lane order
// minimises crossings, hidden candidate hops weighing least.
function corridor(hops: Array<Hop>, xL: number, xR: number) {
  const buses = new Map<string, Bus>();
  for (const h of hops) {
    const bus = buses.get(h.bus) ?? { bus: h.bus, ty: h.ty, hops: [] };
    buses.set(h.bus, bus);
    bus.hops.push(h);
  }
  const B = [...buses.values()];
  const build = (order: Array<Bus>): Array<Line> => {
    const lanes = new Map(order.map((b, i) => [b.bus, order.length === 1 ? (xL + xR) / 2 : xL + (i * (xR - xL)) / (order.length - 1)]));
    return hops.map((h) => {
      const lx = lanes.get(h.bus) ?? xL;
      h.lane = lx;
      h.pts =
        Math.abs(h.sy - h.ty) < 1
          ? [
              [h.sx, h.sy],
              [h.tx, h.ty],
            ]
          : [
              [h.sx, h.sy],
              [lx, h.sy],
              [lx, h.ty],
              [h.tx, h.ty],
            ];
      return { bus: h.bus, kind: h.kind, pts: h.pts };
    });
  };
  const cost = (order: Array<Bus>) => {
    const l = build(order);
    return crossings(segmentsOf(l.filter((x) => x.kind !== "cand"))).length * 10 + crossings(segmentsOf(l)).length;
  };
  // Trying the lanes in every order costs the square of their number: many targets keep the order they stand in.
  let best = B.length > 20 ? { order: [...B].sort((a, b) => a.ty - b.ty), c: 0 } : null;
  if (!best) {
    for (const start of [[...B].sort((a, b) => a.ty - b.ty), [...B].sort((a, b) => b.ty - a.ty)]) {
      let order = start,
        c = cost(order),
        improved = true;
      while (improved) {
        improved = false;
        for (let i = 0; i < order.length - 1; i++) {
          const next = [...order];
          [next[i], next[i + 1]] = [next[i + 1], next[i]];
          const nc = cost(next);
          if (nc < c) {
            order = next;
            c = nc;
            improved = true;
          }
        }
      }
      if (!best || c < best.c) {
        best = { order, c };
      }
    }
  }
  build(sure(best).order);
  const dots: Array<Dot> = [];
  for (const b of B) {
    const visible = b.hops.filter((h) => h.kind !== "cand" && Math.abs(h.sy - h.ty) >= 1);
    const ys = [...new Set(visible.map((h) => h.sy))];
    if (ys.length < 2) {
      continue;
    }
    const far = ys.reduce((a, y) => (Math.abs(y - b.ty) > Math.abs(a - b.ty) ? y : a));
    for (const y of ys) {
      if (y !== far) {
        const h = sure(visible.find((h) => h.sy === y));
        dots.push({ x: h.lane, y, kind: h.kind, src: h.src, tgt: h.tgt });
      }
    }
  }
  return dots;
}

// Outputs: a layered layout. A group sits left of everything it contains (rank = longest
// containment chain down to an outbound; column = maxRank − rank). A group with exactly one
// container may instead sit right under it (a short arrow down); that variant is kept only
// if it makes the block smaller. Edges that skip columns take a channel slot per (target,
// column). Columns are packed from the top, then aligned with their neighbours only within
// the height the tallest column already needs.
function layoutExit(): Layout | null {
  const area = sure($("graph-world")).querySelector<HTMLElement>(".xarea");
  if (!area) {
    return null;
  }
  const cards = [...area.querySelectorAll<HTMLElement>("[data-node]")].map((el) => ({ el, id: el.dataset.node ?? "" })),
    ids = new Set(cards.map((c) => c.id));
  const members = new Map<string, Array<Member>>();
  for (const id of ids) {
    const n = graphNode(id);
    if (isGroup(n)) {
      members.set(
        id,
        n.members.filter((m) => ids.has(m.to)),
      );
    }
  }
  const containers = new Map<string, Array<string>>();
  for (const [g, ms] of members) {
    for (const m of ms) {
      if (members.has(m.to)) {
        containers.set(m.to, [...(containers.get(m.to) || []), g]);
      }
    }
  }
  for (const c of cards) {
    c.el.style.width = COL_W + "px";
  }
  const heights = new Map(cards.map((c) => [c.id, c.el.offsetHeight]));
  const sources = graphView.edges.filter((e) => e.kind !== "detour" && ids.has(e.to) && !ids.has(e.from) && graphView.el.has(e.from));
  const rows = new Map(sources.map((e) => [e.from, rel(sure(graphView.el.get(e.from))).cy]));
  const areaBox = rel(area);

  const stacks = new Map<string, string>();
  for (const [g, ms] of members) {
    const under = stacks.get(g);
    if (under !== undefined && stacks.has(under)) {
      continue;
    } // at most three cards per stack
    const pick = [...ms]
      .sort((a, b) => Number(a.weak) - Number(b.weak))
      .find((m) => members.has(m.to) && containers.get(m.to)?.length === 1 && !stacks.has(m.to) && m.to !== g);
    if (pick) {
      stacks.set(pick.to, g);
    }
  }
  const plain = plan(new Map()),
    stacked = stacks.size ? plan(stacks) : null;
  const best = stacked && stacked.width * stacked.height <= plain.width * plain.height ? stacked : plain;
  graphView.foldY = new Map();
  for (const i of best.items.values()) {
    if (i.card) {
      i.card.style.left = i.l - areaBox.l + "px";
      i.card.style.top = i.top - areaBox.t + "px";
      i.card.classList.toggle("invalid", best.cyclic.has(i.id) || i.card.classList.contains("missing"));
      const next = i.card.nextElementSibling,
        fold = next instanceof HTMLElement && next.classList.contains("gfold") ? next : null;
      if (fold) {
        const top = i.top + i.h - fold.offsetHeight - 5;
        fold.style.left = i.l - areaBox.l + 8 + "px";
        fold.style.top = top - areaBox.t + "px";
        fold.style.width = COL_W - 14 + "px";
        graphView.foldY.set(i.id, top + fold.offsetHeight / 2);
      }
    }
  }
  best.tunnels = graphView.edges.filter((e) => e.kind === "detour" && best.items.has(e.from) && best.items.has(e.to));
  area.style.width = best.width + (best.tunnels.length ? 16 + 8 * new Set(best.tunnels.map((e) => e.to)).size : 0) + "px";
  area.style.height = best.height + "px";
  return best;

  function plan(wanted: Map<string, string>): Layout {
    const stacks = new Map(wanted),
      rank = new Map<string, number>(),
      cyclic = new Set<string>();
    for (;;) {
      rank.clear();
      cyclic.clear();
      const visiting = new Set<string>();
      // A membership cycle is invalid config; it is marked and kept out of the ranking.
      const rankOf = (id: string): number => {
        const known = rank.get(id);
        if (known !== undefined) {
          return known;
        }
        if (visiting.has(id)) {
          cyclic.add(id);
          return 0;
        }
        visiting.add(id);
        const m = members.get(id);
        const r = m ? Math.max(0, ...m.map((x) => rankOf(x.to) + (stacks.get(x.to) === id ? 0 : 1))) : 0;
        visiting.delete(id);
        rank.set(id, r);
        return r;
      };
      for (const id of ids) {
        rankOf(id);
      }
      // A stack holds only if the container's other members leave it in the child's column.
      const broken = [...stacks].filter(([x, p]) => rank.get(x) !== rank.get(p));
      if (!broken.length) {
        break;
      }
      for (const [x] of broken) {
        stacks.delete(x);
      }
    }
    const maxRank = Math.max(0, ...rank.values());
    const colOf = (id: string) => (graphNode(id)?.kind === "action" ? 0 : maxRank - (rank.get(id) ?? 0));
    const edges = sources.map((e): Link => ({ src: e.from, tgt: e.to, kind: e.kind, from: -1, weak: false, chain: [], hops: [] }));
    for (const [g, ms] of members) {
      for (const m of ms) {
        const stacked = stacks.get(m.to) === g;
        if (stacked || colOf(m.to) > colOf(g)) {
          edges.push({ src: g, tgt: m.to, kind: m.kind, from: colOf(g), stacked, weak: m.weak, folded: m.folded, chain: [], hops: [] });
        } else {
          cyclic.add(g);
        }
      }
    }
    const items = new Map<string, Item>(),
      y = new Map(rows),
      item = (id: string) => sure(items.get(id)),
      nowhere = { off: 0, top: 0, l: 0, r: 0 };
    for (const c of cards) {
      items.set(c.id, {
        ...nowhere,
        id: c.id,
        col: colOf(c.id),
        h: heights.get(c.id) ?? 0,
        card: c.el,
        preds: [],
        succs: [],
        order: items.size,
      });
    }
    for (const e of edges) {
      const chain = [e.src];
      if (!e.stacked) {
        for (let c = e.from + 1; c < colOf(e.tgt); c++) {
          const id = `${e.tgt}@${c}`;
          if (!items.has(id)) {
            items.set(id, { ...nowhere, id, col: c, h: 6, dummy: true, soft: true, preds: [], succs: [], order: 1e4 + items.size });
          }
          if (!e.weak) {
            item(id).soft = false;
            item(id).h = 14;
          }
          chain.push(id);
        }
      }
      chain.push(e.tgt);
      e.chain = chain;
      if (e.stacked) {
        continue;
      }
      for (let i = 1; i < chain.length; i++) {
        item(chain[i]).preds.push({ id: chain[i - 1], soft: e.weak });
        items.get(chain[i - 1])?.succs.push({ id: chain[i], soft: e.weak });
      }
    }
    const cols = Math.max(...[...items.values()].map((i) => i.col)) + 1;
    const buses = Array.from({ length: cols }, () => new Set<string>());
    for (const e of edges) {
      if (!e.stacked) {
        for (let i = 1; i < e.chain.length; i++) {
          buses[item(e.chain[i]).col].add(e.tgt);
        }
      }
    }
    const colX = [0];
    for (let c = 1; c < cols; c++) {
      colX[c] = colX[c - 1] + COL_W + Math.max(MIN_GAP, 20 + LANE * buses[c].size);
    }
    const childOf = new Map([...stacks].map(([x, p]) => [p, x]));
    const units: Array<Unit> = [];
    for (const i of items.values()) {
      if (stacks.has(i.id)) {
        continue;
      }
      const ms = [i];
      for (let id = childOf.get(i.id); id && ms.length < 3; id = childOf.get(id)) {
        ms.push(item(id));
      }
      let off = 0;
      for (const m of ms) {
        m.off = off;
        off += m.h + STACK_GAP;
      }
      units.push({ col: i.col, ms, h: off - STACK_GAP, dummy: i.dummy, soft: i.soft, order: i.order, key: null, top: 0 });
    }
    const mean = (l: Array<Near>) => (l.length ? l.reduce((a, p) => a + (y.get(p.id) ?? 0), 0) / l.length : null);
    const want = (u: Unit, dir: "preds" | "succs" = "preds", inner = false) => {
      const tops: Array<number> = [];
      for (const m of u.ms) {
        const known = m[dir].filter((p) => y.has(p.id) && (!inner || items.has(p.id)));
        const k = mean(known.filter((p) => !p.soft)) ?? mean(known);
        if (k !== null) {
          tops.push(k - m.off - m.h / 2);
        }
      }
      return tops.length ? tops.reduce((a, b) => a + b) / tops.length : null;
    };
    const place = (u: Unit, top: number) => {
      u.top = top;
      for (const m of u.ms) {
        m.top = top + m.off;
        y.set(m.id, m.top + m.h / 2);
      }
    };
    const spacing = (a: Unit, b: Unit) => (a.dummy || b.dummy ? 6 : 10);
    const top0 = areaBox.t,
      columns: Array<Array<Unit>> = [];
    for (let c = 0; c < cols; c++) {
      const col = units.filter((u) => u.col === c);
      for (const u of col) {
        const w = want(u);
        u.key = w === null ? null : w + u.h / 2;
      }
      // Barycentre order; a straight channel wins ties; nodes nothing points at go last.
      col.sort(
        (a, b) => (a.key ?? 1e9) - (b.key ?? 1e9) || Number(!!(b.dummy && !b.soft)) - Number(!!(a.dummy && !a.soft)) || a.order - b.order,
      );
      let cursor = top0;
      col.forEach((u, k) => {
        place(u, k ? cursor + spacing(col[k - 1], u) : cursor);
        cursor = u.top + u.h;
      });
      columns.push(col);
    }
    const bottom = (col: Array<Unit>) => {
      const last = col.at(-1);
      return last ? last.top + last.h : top0;
    };
    const H = Math.max(...columns.map(bottom));
    // Alternating sweeps inside the block only: rule rows order the first column, the
    // corridor from the rules bends anyway.
    const rtl = [...columns].reverse();
    for (const [dir, order] of [
      ["succs", rtl],
      ["preds", columns],
      ["succs", rtl],
    ] as const) {
      for (const col of order) {
        col.forEach((u, k) => {
          const w = want(u, dir, true);
          if (w === null) {
            return;
          }
          const floor = k ? col[k - 1].top + col[k - 1].h + spacing(col[k - 1], u) : top0;
          const t = Math.min(Math.max(w, floor), u.top + H - bottom(col));
          if (t < u.top - 0.5) {
            place(u, t);
          } else if (t > u.top + 0.5) {
            const s = t - u.top;
            for (const v of col.slice(k)) {
              place(v, v.top + s);
            }
          }
        });
      }
    }
    for (const i of items.values()) {
      i.l = areaBox.l + colX[i.col];
      i.r = i.l + COL_W;
    }
    return { items, edges, y, cols, colX, cyclic, areaL: areaBox.l, width: colX[cols - 1] + COL_W, height: H - top0, tunnels: [] };
  }
}

export function pathD(L: { pts: Array<Point> }, hops: Array<Crossing>): string {
  const P = L.pts,
    R = 8,
    J = 5;
  let d = `M${P[0][0]} ${P[0][1]}`;
  for (let i = 0; i < P.length - 1; i++) {
    const a = P[i],
      b = P[i + 1],
      last = i === P.length - 2;
    const dx = Math.sign(b[0] - a[0]),
      dy = Math.sign(b[1] - a[1]);
    const len = Math.abs(b[0] - a[0]) + Math.abs(b[1] - a[1]);
    const r = last ? 0 : Math.min(R, len / 2, (Math.abs(P[i + 2][0] - b[0]) + Math.abs(P[i + 2][1] - b[1])) / 2);
    if (dy === 0) {
      const xs = [...new Set(hops.flatMap((h) => (h.h.a === a && h.h.b === b ? [h.x] : [])))].sort((p, q) => dx * (p - q));
      for (const x of xs) {
        d += `L${x - dx * J} ${a[1]}A${J} ${J} 0 0 ${dx > 0 ? 1 : 0} ${x + dx * J} ${a[1]}`;
      }
    }
    d += `L${b[0] - dx * r} ${b[1] - dy * r}`;
    if (!last) {
      const c = P[i + 2];
      d += `Q${b[0]} ${b[1]} ${b[0] + Math.sign(c[0] - b[0]) * r} ${b[1] + Math.sign(c[1] - b[1]) * r}`;
    }
  }
  return d;
}
function simplify(P: Array<Point>) {
  const out: Array<Point> = [];
  for (const p of P) {
    const last = out.at(-1);
    if (last && Math.abs(last[0] - p[0]) < 0.5 && Math.abs(last[1] - p[1]) < 0.5) {
      continue;
    }
    const a = out.at(-2);
    if (last && a) {
      if (
        (Math.abs(a[0] - last[0]) < 0.5 && Math.abs(last[0] - p[0]) < 0.5) ||
        (Math.abs(a[1] - last[1]) < 0.5 && Math.abs(last[1] - p[1]) < 0.5)
      ) {
        out.pop();
      }
    }
    out.push(p);
  }
  return out;
}
export function drawEdges(): void {
  const world = $("graph-world");
  const field = $("graph");
  if (!world || !field?.clientWidth || field.closest("[hidden]") || !graphView.nodes.size) {
    return;
  }
  world.querySelector("svg.gedges")?.remove();
  const X = layoutExit(),
    el = (id: string) => graphView.el.get(id),
    box = (id: string) => rel(sure(el(id)));
  const lines: Array<DrawnLine> = [],
    dots: Array<Dot> = [];
  const route = world.querySelector(".gb-route"),
    dnsBlock = world.querySelector(".gb-dns"),
    exit = world.querySelector(".gb-exit"),
    dsrv = world.querySelector(".gb-dsrv"),
    inBlock = world.querySelector(".gb-in");
  if (X && exit) {
    const item = (id: string) => sure(X.items.get(id));
    const exitBox = rel(exit),
      start = route ? rel(route).r : inBlock ? rel(inBlock).r : exitBox.l - 120;
    const per = Array.from({ length: X.cols }, (): Array<Hop> => []);
    for (const e of X.edges) {
      e.hops = [];
      if (e.stacked) {
        const a = item(e.src),
          b = item(e.tgt),
          x = a.l + 28;
        e.hops.push({
          pts: [
            [x, a.top + a.h],
            [x, b.top - 2],
          ],
        });
        continue;
      }
      for (let i = 1; i < e.chain.length; i++) {
        const a = e.chain[i - 1],
          b = item(e.chain[i]);
        const sy = i === 1 && e.folded ? (graphView.foldY.get(a) ?? X.y.get(a)) : X.y.get(a);
        const h: Hop = {
          bus: e.tgt,
          kind: e.kind,
          src: e.src,
          tgt: e.tgt,
          sx: X.items.get(a)?.r ?? box(a).r + 4,
          sy: sy ?? 0,
          tx: b.dummy ? b.l : b.l - 2,
          ty: X.y.get(b.id) ?? 0,
          lane: 0,
          pts: [],
        };
        per[b.col].push(h);
        e.hops.push(h);
      }
    }
    per.forEach((hops, c) =>
      dots.push(...corridor(hops, c ? X.areaL + X.colX[c - 1] + COL_W + 10 : start + 22, c ? X.areaL + X.colX[c] - 10 : exitBox.l - 26)),
    );
    for (const e of X.edges) {
      lines.push({ bus: e.tgt, kind: e.kind, src: e.src, tgt: e.tgt, folded: e.folded, pts: simplify(e.hops.flatMap((h) => h.pts)) });
    }
  }
  if (X) {
    // A chain leaves on the right of the exits and comes back to the one it dials through.
    const item = (id: string) => sure(X.items.get(id));
    const lanes = [...new Set(X.tunnels.map((e) => e.to))];
    for (const e of X.tunnels) {
      const a = item(e.from),
        b = item(e.to),
        lane = X.areaL + X.width + 14 + 8 * lanes.indexOf(e.to),
        y = (i: Item) => i.top + Math.min(i.h / 2, 16) + 6;
      lines.push({
        bus: "detour " + e.to,
        kind: "detour",
        src: e.from,
        tgt: e.to,
        pts: [
          [a.r, y(a)],
          [lane, y(a)],
          [lane, y(b)],
          [b.r + 2, y(b)],
        ],
      });
    }
  }
  if (dnsBlock && dsrv) {
    const hops = graphView.edges
      .filter((e) => graphNode(e.to)?.area === "dns" && el(e.from) && el(e.to))
      .map((e): Hop => {
        const a = box(e.from),
          b = box(e.to);
        return {
          bus: e.to,
          kind: ["final", "reject"].includes(e.kind) ? e.kind : "dns",
          src: e.from,
          tgt: e.to,
          sx: a.r + 4,
          sy: a.cy,
          tx: b.l - 2,
          ty: b.cy,
          lane: 0,
          pts: [],
        };
      });
    dots.push(...corridor(hops, rel(dnsBlock).r + 22, rel(dsrv).l - 26));
    for (const h of hops) {
      lines.push({ bus: h.bus, kind: h.kind, src: h.src, tgt: h.tgt, pts: h.pts });
    }
  }
  if (inBlock && route) {
    const inputs = graphView.edges.filter((e) => e.kind === "input" && el(e.from) && el(e.to)),
      routeBox = rel(route),
      lane = rel(inBlock).r + 40;
    for (const e of inputs) {
      const s = box(e.from),
        t = box(e.to);
      lines.push({
        bus: "input",
        kind: "input",
        src: e.from,
        tgt: e.to,
        pts: simplify([
          [s.r, s.cy],
          [lane, s.cy],
          [lane, t.cy],
          [routeBox.l - 2, t.cy],
        ]),
      });
    }
    if (inputs.length > 1) {
      for (const e of inputs.slice(1)) {
        dots.push({ x: lane, y: box(e.from).cy, kind: "input", src: e.from, tgt: e.to });
      }
    }
  }
  if (route && dnsBlock) {
    const d = rel(dnsBlock),
      lane = rel(route).l - 34;
    for (const e of graphView.edges.filter((e) => e.to === "dns-entry" && el(e.from))) {
      const s = box(e.from);
      lines.push({
        bus: "hijack",
        kind: "dns",
        src: e.from,
        tgt: "dns-entry",
        pts: [
          [s.l - 4, s.cy],
          [lane, s.cy],
          [lane, d.t + 22],
          [d.l - 2, d.t + 22],
        ],
      });
    }
  }
  const ns = "http://www.w3.org/2000/svg",
    svg = document.createElementNS(ns, "svg");
  svg.classList.add("gedges");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("width", String(world.offsetWidth));
  svg.setAttribute("height", String(world.offsetHeight));
  const defs = document.createElementNS(ns, "defs");
  for (const k of ["route", "final", "reject", "dns", "input", "sel", "cand", "detour"]) {
    const m = document.createElementNS(ns, "marker");
    for (const [a, v] of Object.entries({
      id: "gm-" + k,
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
  const visible = lines.filter((l) => l.kind !== "cand"),
    hops = crossings(segmentsOf(visible));
  for (const L of [...lines.filter((l) => l.kind === "cand"), ...visible]) {
    if (L.pts.length < 2) {
      continue;
    }
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", pathD(L, L.kind === "cand" ? [] : hops));
    p.setAttribute("class", `edge-line k-${L.kind}`);
    p.setAttribute("marker-end", `url(#gm-${L.kind})`);
    p.dataset.from = L.src;
    p.dataset.to = L.tgt;
    p.dataset.kind = L.kind;
    if (L.folded) {
      p.dataset.folded = "";
    }
    const title = document.createElementNS(ns, "title");
    title.textContent = `${L.src} → ${L.tgt}`;
    p.append(title);
    svg.append(p);
  }
  for (const d of dots) {
    const c = document.createElementNS(ns, "circle");
    c.setAttribute("cx", String(d.x));
    c.setAttribute("cy", String(d.y));
    c.setAttribute("r", "3.4");
    c.setAttribute("class", `gjoin k-${d.kind}`);
    c.dataset.from = d.src;
    c.dataset.to = d.tgt;
    svg.append(c);
  }
  world.prepend(svg);
  graphView.width = world.offsetWidth;
  graphView.height = world.offsetHeight;
  graphView.stale = false;
  if (!graphView.fitted && !restoreGraph()) {
    fitGraph();
  }
  markSelection();
}

// Focus: the element, its edges and, for traffic, the chain of selected members to an outbound.
export function focusGraph(id: string | undefined, chip?: Element | null): void {
  clearGraphFocus();
  const world = $("graph-world");
  if (!world || !id) {
    return;
  }
  const paths = [...world.querySelectorAll<SVGElement>("svg.gedges [data-from]")],
    mark = (el: Element | undefined) => el?.classList.add("hl");
  const markPath = (p: SVGElement) => {
    mark(p);
    mark(graphView.el.get(p.dataset.from));
    mark(graphView.el.get(p.dataset.to));
  };
  if (chip) {
    mark(chip);
  }
  if (graphNode(id)?.kind === "rule-set") {
    for (const r of graphView.rows) {
      if (r.dependencies.includes(id)) {
        mark(graphView.el.get(r.id));
      }
    }
  } else {
    const queue: Array<string | undefined> = [];
    for (const p of paths) {
      if (p.dataset.kind === "cand" && p.dataset.from !== id) {
        continue;
      }
      if (p.dataset.from === id || p.dataset.to === id) {
        markPath(p);
        if (p.dataset.from === id && p.dataset.kind !== "cand") {
          queue.push(p.dataset.to);
        }
      }
    }
    for (const seen = new Set<string | undefined>(); queue.length;) {
      const t = queue.shift();
      if (seen.has(t)) {
        continue;
      }
      seen.add(t);
      for (const p of paths) {
        if (p.dataset.from === t && ["sel", "detour"].includes(p.dataset.kind ?? "")) {
          markPath(p);
          queue.push(p.dataset.to);
        }
      }
    }
  }
  mark(graphView.el.get(id));
  const server = graphNode(id);
  if (server?.kind === "dns-server") {
    mark(graphView.el.get(`outbound[${server.config.dial?.detour}]`));
  }
  world.classList.add("focus");
}
// The members a group keeps folded: their links leave from its «ещё K» row.
function focusFolded(fold: HTMLElement) {
  clearGraphFocus();
  const world = sure($("graph-world")),
    id = `outbound[${fold.dataset.fold}]`;
  for (const p of world.querySelectorAll<SVGElement>("svg.gedges .edge-line[data-folded]")) {
    if (p.dataset.from === id) {
      p.classList.add("hl");
      graphView.el.get(p.dataset.to)?.classList.add("hl");
    }
  }
  fold.classList.add("hl");
  graphView.el.get(id)?.classList.add("hl");
  world.classList.add("focus");
}
export function clearGraphFocus(): void {
  const world = $("graph-world");
  if (!world) {
    return;
  }
  world.classList.remove("focus");
  world.querySelectorAll(".hl").forEach((x) => x.classList.remove("hl"));
}
export function markSelection(): void {
  for (const [id, e] of graphView.el) {
    const n = graphNode(id);
    e.classList.toggle("selected", !!graphSelected && (id === graphSelected || (n && "section" in n && n.section === graphSelected)));
    e.classList.toggle("new", id === fresh);
  }
}

// Code popovers: any object of the graph or of a connection trace shows the YAML it is written
// as, with its path; editing goes through the object editor.
export function configObject(objects: Objects | undefined, id: string): FoundObject | null {
  const m = /^(route|dns)\.action\[(\d+)\]$/.exec(id),
    key = m ? `${m[1]}.rules[${m[2]}]` : id;
  const found = objects?.[key] ?? objects?.[key.replace(/^outbound\[/, "endpoint[")];
  return found ? { id: key, path: found.path, value: found.text } : null;
}
export function closeGraphPopover(): void {
  for (const p of document.querySelectorAll<HTMLElement>(".gpop")) {
    p.hidden = true;
  }
  for (const g of document.querySelectorAll<HTMLElement>(".tgraph")) {
    g.style.minHeight = "";
  }
  document.querySelectorAll(".gcard.open,.grow.open,.gset.open").forEach((x) => x.classList.remove("open"));
}
const COPIES = /^(?:(?:inbounds|outbounds|endpoints|groups|subscriptions|rule_sets|dns\.upstreams)\.|(?:route|dns)\.rules\[)/;
export function openPopover(
  container: HTMLElement,
  anchor: HTMLElement,
  id: string,
  title: string,
  note: string,
  value: string | undefined,
  scale = 1,
): void {
  closeGraphPopover();
  const pop = container.querySelector<HTMLElement>(":scope > .gpop");
  if (!pop) {
    return;
  }
  const inGraph = container.matches(".graphwrap"),
    objects = inGraph ? model.v?.objects : snap.v?.objects,
    demo = !!snap.v?.demo,
    path = configObject(objects, id)?.path;
  const rule = /^(route|dns)\.rules\[(\d+)\]$/.exec(id),
    exit = inGraph && /^outbound\[(.*)\]$/.exec(id);
  pop.innerHTML = `<header><b></b><span class="gnote"></span><button class="gx" aria-label="${T("Закрыть")}">×</button></header>${rule ? `<p class="gnum">${esc(ruleNumbers(rule[1], +rule[2], objects))}</p>` : ""}${exit && snap.v && exits(snap.v.config).some((o) => o.tag === exit[1]) ? '<p class="gstate"></p>' : ""}<pre></pre><div class="gacts"><button type="button" data-act="edit">${demo ? T("Открыть в редакторе") : T("Редактировать")}</button><button type="button" data-act="source">${T("Открыть в YAML")}</button>${inGraph && !demo && COPIES.test(path || "") ? `<button type="button" data-act="copy">${T("Дублировать")}</button>` : ""}${inGraph ? `<button type="button" data-act="link">${T("Скопировать ссылку")}</button>` : ""}</div>`;
  sure(pop.querySelector("b")).textContent = visible(title);
  sure(pop.querySelector("header .gnote")).textContent = visible(note);
  if (value === undefined) {
    sure(pop.querySelector("pre")).textContent =
      inGraph && graphNode(id)?.subscription ? T("Сервер из подписки: в YAML его нет.") : T("Объекта с этим тегом нет в конфиге.");
  } else {
    sure(pop.querySelector("pre")).innerHTML = inked(value);
  }
  sure(pop.querySelector<HTMLElement>("[data-act=edit]")).hidden = value === undefined;
  if (inGraph && anchor.matches(".grow:not(.final):not(.service)") && !demo) {
    for (const [label, direction, neighbor] of [
      [T("Выше"), -1, anchor.previousElementSibling],
      [T("Ниже"), 1, anchor.nextElementSibling],
    ] as const) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = label;
      button.setAttribute("aria-label", T("Переместить правило ") + label.toLowerCase());
      button.dataset.move = String(direction);
      button.disabled = !neighbor?.matches(OWN_ROW);
      sure(pop.querySelector(".gacts")).append(button);
    }
  }
  pop.dataset.node = id;
  pop.hidden = false;
  anchor.classList.add("open");
  if (inGraph) {
    if (exit) {
      fillState(pop);
    }
    placePopover();
    return;
  }
  const a = anchor.getBoundingClientRect(),
    c = container.getBoundingClientRect();
  pop.style.left = (a.left - c.left) / scale + "px";
  pop.style.top = (a.bottom - c.top) / scale + 6 + "px";
  pop.style.minWidth = Math.max(260, a.width / scale) + "px";
  // The trace box scrolls sideways, so an overflowing popover would add a vertical scrollbar:
  // grow the trace to hold it instead, and keep it inside the box horizontally.
  if (container.classList.contains("tgraph")) {
    pop.style.left = Math.max(8, Math.min(pop.offsetLeft, container.scrollWidth - pop.offsetWidth - 8)) + "px";
    const need = pop.offsetTop + pop.offsetHeight + 16;
    if (need > container.offsetHeight) {
      container.style.minHeight = need + "px";
    }
  }
}
const OWN_ROW = ".grow:not(.final):not(.service)";
// The card of an object stands over the field, not in the scaled world, beside what it is about.
function placePopover() {
  const pop = $("gpop"),
    field = $("graph"),
    anchor = field?.querySelector(".open");
  if (!pop || pop.hidden || !field || !anchor) {
    return;
  }
  const f = field.getBoundingClientRect(),
    r = anchor.getBoundingClientRect(),
    w = pop.offsetWidth,
    h = pop.offsetHeight,
    room = field.clientHeight - 52;
  const below = r.bottom - f.top + 6,
    above = r.top - f.top - 6 - h;
  const fits = (below + h <= room && below > 0) || (above >= 8 && above + h <= room),
    right = r.right - f.left + 8,
    left = r.left - f.left - w - 8;
  pop.style.left =
    (fits
      ? Math.max(8, Math.min(r.left - f.left, field.clientWidth - w - 8))
      : right + w <= field.clientWidth - 8
        ? right
        : left >= 8
          ? left
          : Math.max(8, field.clientWidth - w - 8)) + "px";
  pop.style.top =
    (below + h <= room && below > 0 ? below : above >= 8 && above + h <= room ? above : Math.max(8, Math.min(below, room - h))) + "px";
}
// How an exit is now: its last measured delay and the connections that go through it.
let through: Array<Connection> | null = null;
// As the Overview counts it: null — the last check failed, undefined — nobody measured. A group is as fast as what it chose:
// one that measures by its own numbers, one chosen by hand by the newest known.
function delayOf(tag: string, seen: Array<string> = []): number | null | undefined {
  const groups = sure(snap.v).groups,
    g = groups.find((g) => g.tag === tag);
  if (!g || seen.includes(tag)) {
    return groups
      .flatMap((g) => g.delays.flatMap((d) => (d.tag === tag ? [{ ms: d.ms, at: g.probed_ms || 0 }] : [])))
      .sort((a, b) => b.at - a.at)
      .at(0)?.ms;
  }
  const got = [...(g.chosen?.tcp || [g.tcp]), ...(g.chosen?.udp || [g.udp])].flatMap((m) => {
      if (!m) {
        return [];
      }
      const own = g.kind !== "manual" && !groups.some((x) => x.tag === m) && g.delays.find((d) => d.tag === m);
      return [own ? own.ms : delayOf(m, [...seen, tag])];
    }),
    good = got.filter((x) => typeof x === "number");
  return good.length ? Math.min(...good) : got.includes(undefined) ? undefined : null;
}
function fillState(pop: HTMLElement) {
  const tag = /^outbound\[(.*)\]$/.exec(pop.dataset.node ?? "")?.[1],
    out = pop.querySelector(".gstate");
  if (!out || tag === undefined) {
    return;
  }
  const delay = delayOf(tag);
  const show = () => {
    if (pop.hidden || pop.querySelector(".gstate") !== out) {
      return;
    }
    const n = through?.filter((c) => !c.closed && c.chain.includes(tag)).length;
    const text =
      [
        delay === undefined ? T("задержка не измерялась") : delay === null ? T("не отвечает") : ms(delay),
        n === undefined ? "…" : counted(n, T("соединение"), T("соединения"), T("соединений")),
      ].join(" · ") + " · ";
    if (!out.firstChild) {
      out.innerHTML = `<span></span><button type="button" class="link" data-act="connections">${T("Показать")}</button>`;
    }
    out.classList.toggle("bad", delay === null);
    sure(out.firstChild).textContent = text;
  };
  show();
  api<ConnectionList>("connections").then(
    (r) => {
      through = r.connections;
      show();
    },
    () => {},
  );
}
/** Copies the address of an object without the token of the sign-in. */
export function copyLink(id: string): void {
  void copyText(
    location.href.replace(/#.*/, "") + nav.address("config", { sub: configObject(model.v?.objects, id)?.path || id }),
    T("Ссылка на объект скопирована"),
  );
}
/** Shows an object: `then` runs when it is selected, which waits for an answer when the form holds an unsaved text. */
export function pickObject(id: string | null, then?: () => void): void {
  const go = () => {
    if (id) {
      selectObject(id);
    } else {
      clearSelection();
    }
    if (id && graphView.folded.has(id)) {
      renderGraph(true);
    }
    flush();
    then?.();
  };
  if (id === graphSelected) {
    go();
    return;
  }
  leaveForm(go, () => nav.moved());
}
/** Goes on with `go`, first asking about an unsaved text in the form of an object, and `then` when it was given up. */
export function leaveForm(go: () => void, then?: () => void): void {
  if (!formDirty()) {
    go();
    return;
  }
  void ask({
    title: T("Отбросить правку объекта?"),
    text: T`Текст в форме «${selection.v?.found?.path || selection.v?.node.id}» изменён и не перенесён в черновик. Он пропадёт.`,
    ok: T("Отбросить"),
    cancel: T("Вернуться к форме"),
    danger: true,
  }).then((yes) => {
    if (yes) {
      form.v.text = form.v.base;
      go();
      then?.();
    } else {
      openConfig(false);
      nav.moved(true);
      $("object-source")?.focus();
    }
  });
}
function clearSelection() {
  graphSelected = null;
  form.set({ id: null, base: "", text: "" });
  selection.set(null);
  markSelection();
}
/** Shows an object in the graph with its form open, by the id the graph uses: one step for «Назад». */
export function openObject(id: string, focus = false): boolean {
  nav.quiet(() => openConfig(false));
  if (!graphNodeExists(id)) {
    renderGraph(true);
  }
  if (!graphNodeExists(id)) {
    nav.moved(true);
    return false;
  }
  editObject(id, focus);
  return true;
}
/** Opens the form of an object beside the graph, or under it, above what is pinned to the bottom. */
export function editObject(id: string, focus = true): void {
  maximizeGraph(false);
  pickObject(id, () => {
    nav.moved(true);
    fresh = null;
    markSelection();
    if (focus) {
      ($("object-source") || $("object-title"))?.focus({ preventScroll: true });
    }
    showForm();
    // The field is narrower with the form beside it. Whoever scrolled the page meanwhile is left alone.
    const top = scrollY;
    requestAnimationFrame(() =>
      requestAnimationFrame(() => {
        reveal(graphView.el.get(id));
        if (scrollY === top) {
          showForm();
        }
      }),
    );
  });
}
/** Scrolls the page so that the form with its button is over what is pinned to the bottom. */
export function showForm(): void {
  const card = $("object-editor");
  if (!card?.checkVisibility()) {
    return;
  }
  const r = card.getBoundingClientRect(),
    pinned = [...document.querySelectorAll("#draft-bar,.tabbar")]
      .flatMap((e) => (e.checkVisibility() ? [e.getBoundingClientRect().top] : []))
      .filter((t) => t > 200);
  const down = r.bottom - Math.min(innerHeight, ...pinned) + 10,
    up = r.top - Math.max(48, sure(document.querySelector("#config .top")).getBoundingClientRect().bottom) - 8;
  if (down > 0) {
    scrollBy(0, Math.min(down, Math.max(up, 0)));
  } else if (up < 0) {
    scrollBy(0, up);
  }
}
/** Points at an object just added: it is outlined and brought into the field. */
export function showNew(id: string): void {
  maximizeGraph(false);
  openConfig(false);
  fresh = id;
  freshText = model.v?.objects[id]?.text;
  renderGraph(true);
  const e = graphView.el.get(id);
  if (!e) {
    return;
  }
  e.focus({ preventScroll: true });
  requestAnimationFrame(() => {
    reveal(graphView.el.get(id));
    sure($("graph")).scrollIntoView({ block: "nearest" });
  });
}
const rowId = (row: Element) => (row instanceof HTMLElement ? (row.dataset.node ?? "") : "");
export function popoverAction(e: Event, pop: HTMLElement): void {
  const act = closest(e, "[data-act]")?.dataset.act,
    id = pop.dataset.node ?? "";
  const direction = closest(e, "[data-move]")?.dataset.move;
  if (direction) {
    const row = graphView.el.get(id);
    const neighbor = direction === "-1" ? row?.previousElementSibling : row?.nextElementSibling;
    if (!neighbor?.matches(OWN_ROW)) {
      return;
    }
    const before = direction === "-1" ? neighbor : neighbor.nextElementSibling;
    moveDraftRule(id, before instanceof HTMLElement && before.matches(OWN_ROW) ? (before.dataset.node ?? "") : "", rowId(neighbor));
  } else if (closest(e, ".gx")) {
    const focused = pop.contains(document.activeElement);
    const anchor = pop.parentElement?.querySelector<HTMLElement>(".open");
    closeGraphPopover();
    if (focused) {
      anchor?.focus();
    }
  } else if (act === "edit") {
    closeGraphPopover();
    openObject(id, true);
  } else if (act === "source") {
    const owner = graphNode(id)?.subscription;
    closeGraphPopover();
    void openYamlAt((configObject(model.v?.objects, id) ?? configObject(model.v?.objects, `outbound[${owner}]`))?.path || "route");
  } else if (act === "copy") {
    const from = configObject(model.v?.objects, id);
    closeGraphPopover();
    if (from) {
      duplicate(from);
    }
  } else if (act === "link") {
    copyLink(id);
  } else if (act === "connections") {
    closeGraphPopover();
    goConnections({ outbound: /^outbound\[(.*)\]$/.exec(id)?.[1] });
  }
}
const rulePath = (n: { id: string }) => model.v?.objects[n.id]?.path || n.id;
function nodeNote(n: GraphNode) {
  if (n.kind === "rule") {
    return n.rule.rule_set ? "rule_set: " + list(n.rule.rule_set).join(", ") : n.continuing ? T("не завершает обработку") : "";
  }
  if (n.kind === "final") {
    return n.auto ? T("final не задан — первый объект") : "";
  }
  if (n.kind === "rule-set") {
    const users = graphView.rows.filter((r) => r.dependencies.includes(n.id)).map(rulePath);
    return users.length ? T("в ") + users.join(", ") : T("не используется");
  }
  if (n.kind === "action") {
    return T("действие правил ") + usersText(n);
  }
  if (n.kind === "missing") {
    return T("тег не найден");
  }
  if (n.needs?.length && n.alone) {
    return T("нужен: ") + n.needs.join(", ");
  }
  if (isGroup(n)) {
    const sel = n.members.filter((m) => m.kind === "sel").map((m) => visible(m.tag) + (m.net ? " · " + m.net : ""));
    return sel.length ? T("выбран: ") + sel.join(", ") : T("выбор не определён");
  }
  return n.unused ? T("не используется") : "";
}
// The trace shows the active configuration: that is what routed the connection.
addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || e.defaultPrevented || document.querySelector("body > .modal")) {
    return;
  }
  const pop = document.querySelector<HTMLElement>(".gpop:not([hidden])");
  if (pop || !graphMax.v) {
    const anchor = pop?.contains(document.activeElement) ? pop.parentElement?.querySelector<HTMLElement>(".open") : null;
    closeGraphPopover();
    anchor?.focus();
    return;
  }
  maximizeGraph(false);
  if (!$("graph-view")?.contains(document.activeElement)) {
    $("graph-max")?.focus();
  }
});

const world = () => $("graph-world");
type RowDrag = { row: HTMLElement; rows: HTMLElement; pointer: number; y: number; moved: boolean; held?: boolean };
// Dragging a rule by its number reorders the rules in the draft; final always stays last.
let rowDrag: RowDrag | null = null;
function startRowDrag(e: PointerEvent) {
  const grip = closest(e, ".gi.grip");
  if (!grip || !snap.v || snap.v.demo || busy.v) {
    return false;
  }
  const row = sure(grip.closest<HTMLElement>(".grow")),
    rows = sure(row.closest<HTMLElement>(".grows"));
  rowDrag = { row, rows, pointer: e.pointerId, y: e.clientY, moved: false };
  row.classList.add("dragging");
  closeGraphPopover();
  clearGraphFocus();
  return true;
}
function moveRowDrag(e: PointerEvent, d: RowDrag) {
  // Until the pointer moves, a press on the number is a click on the rule.
  if (!d.held) {
    if (Math.abs(e.clientY - d.y) < 5) {
      return;
    }
    d.held = true;
    sure($("graph")).setPointerCapture(d.pointer);
  }
  let before = d.rows.querySelector(".grow.final");
  for (const r of d.rows.querySelectorAll(OWN_ROW)) {
    if (r === d.row) {
      continue;
    }
    const b = r.getBoundingClientRect();
    if (e.clientY < b.top + b.height / 2) {
      before = r;
      break;
    }
  }
  if (before === d.row || d.row.nextElementSibling === before) {
    return;
  }
  d.rows.insertBefore(d.row, before);
  d.moved = true;
  for (const [i, g] of d.rows.querySelectorAll(OWN_ROW + " .gi").entries()) {
    g.textContent = String(i);
  }
  if (graphView.edges.length < 100) {
    drawEdges();
  } else {
    sure(world()).querySelector("svg.gedges")?.remove();
  }
}
function endRowDrag(d: RowDrag) {
  rowDrag = null;
  d.row.classList.remove("dragging");
  graphView.reordered = d.moved;
  if (!d.moved) {
    return;
  }
  sure(d.rows.closest(".gblock")?.querySelector<HTMLElement>(".draft")).hidden = false;
  const next = d.row.nextElementSibling,
    before = next && !next.classList.contains("final") ? rowId(next) : "";
  moveDraftRule(rowId(d.row), before);
}
function moveDraftRule(id: string, before: string, focusId = "") {
  void action(async () => {
    let result: { source: string };
    try {
      result = await api("move", { source: draft.v, id, before });
    } catch (error_) {
      const error = problemOf(error_);
      renderGraph(true);
      throw error.neutral || error.conflict || error.signin
        ? error
        : Object.assign(error, { message: T`Порядок правил остался прежним. ${error.message}` });
    }
    setDraft(result.source);
    toast(
      T("Порядок правил изменён в черновике"),
      graphMax.v
        ? {
            action: {
              label: T("К черновику"),
              run: () => {
                maximizeGraph(false);
                $("draft-bar")?.scrollIntoView({ block: "nearest" });
                $("apply")?.focus();
              },
            },
          }
        : {},
    );
    await syncDraft();
    if (focusId && view.v === "config" && !sourceMode.v) {
      graphView.el.get(focusId)?.focus({ preventScroll: true });
      reveal(graphView.el.get(focusId));
    }
  });
}

function transformGraph() {
  const world = $("graph-world");
  if (!world) {
    return;
  }
  sure($("graph")).scrollLeft = 0;
  sure($("graph")).scrollTop = 0;
  world.style.transform = `translate(${graphView.x}px, ${graphView.y}px) scale(${graphView.scale})`;
  zoomLabel.set(Math.round(graphView.scale * 100) + "%");
  placePopover();
}
// Below this a card's text is no longer readable: a larger graph is shown from its inputs
// (top left) and panned, rather than squeezed whole into the field.
export const READABLE_SCALE = 0.85;
/** Shows the graph from its start, readable; `whole` — all of it, however small. */
export function fitGraph(whole = false): void {
  const viewport = $("graph");
  if (!viewport?.clientWidth || viewport.closest("[hidden]") || !graphView.width) {
    return;
  }
  const fit = Math.min(1, (viewport.clientWidth - 24) / graphView.width, (viewport.clientHeight - 24) / graphView.height);
  graphView.scale = Math.max(whole ? 0.05 : READABLE_SCALE, fit);
  graphView.whole = whole;
  graphView.x = Math.max(12, (viewport.clientWidth - graphView.width * graphView.scale) / 2);
  graphView.y = Math.max(12, (viewport.clientHeight - graphView.height * graphView.scale) / 2);
  graphView.fitted = true;
  graphView.manualZoom = false;
  graphView.moved = false;
  transformGraph();
}
// The view a person left is kept in this browser and saved only when the page is left: the
// scale, the position and the opened groups. Another configuration keeps only the scale.
const GRAPH_KEY = "ours.graph";
type SavedView = { graph?: string; scale: number; x: number; y: number };
type SavedGraph = { view?: SavedView | null; open?: Array<unknown> };
let savedGraph: SavedGraph | null = null;
export const setSavedGraph = (v: SavedGraph | null): void => {
  savedGraph = v;
};
try {
  const saved = readJson<SavedGraph | null>(localStorage.getItem(GRAPH_KEY) ?? "null");
  savedGraph = saved;
  if (Array.isArray(saved?.open)) {
    graphView.open = new Set(saved.open.filter((t) => typeof t === "string"));
  }
} catch {
  // Without the kept view the graph is fitted.
}
const graphHash = () => {
  let h = 0;
  for (const c of [...graphView.nodes.keys()].sort().join("\n")) {
    h = (Math.imul(h, 31) + c.charCodeAt(0)) | 0;
  }
  return (h >>> 0).toString(36);
};
function restoreGraph() {
  const view = savedGraph?.view,
    viewport = sure($("graph"));
  savedGraph = null;
  if (!view || !Number.isFinite(view.scale) || !viewport.clientWidth) {
    return false;
  }
  graphView.scale = Math.max(0.05, Math.min(1.8, view.scale));
  const same = view.graph === graphHash() && Number.isFinite(view.x) && Number.isFinite(view.y);
  const clamp = (v: number, size: number, room: number) => {
    const a = 12,
      b = room - size * graphView.scale - 12;
    return Math.min(Math.max(v, Math.min(a, b)), Math.max(a, b));
  };
  graphView.x = same ? clamp(view.x, graphView.width, viewport.clientWidth) : 12;
  graphView.y = same ? clamp(view.y, graphView.height, viewport.clientHeight) : 12;
  graphView.fitted = true;
  graphView.manualZoom = true;
  graphView.moved = true;
  transformGraph();
  return true;
}
function saveGraph() {
  if (!graphView.nodes.size) {
    return;
  }
  const view =
    graphView.fitted && (graphView.manualZoom || graphView.moved)
      ? { graph: graphHash(), scale: graphView.scale, x: graphView.x, y: graphView.y }
      : null;
  try {
    localStorage.setItem(GRAPH_KEY, JSON.stringify({ view, open: [...graphView.open] }));
  } catch {
    // The next visit starts from a fitted graph.
  }
}
addEventListener("pagehide", saveGraph);
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "hidden") {
    saveGraph();
  }
});
// Expanded, the graph takes the whole window above the rest of the page; the point in the
// middle of the field stays in the middle, a fitted graph is fitted again.
export function maximizeGraph(on: boolean): void {
  const field = $("graph");
  if (graphMax.v === on || !field) {
    return;
  }
  const s = graphView.scale,
    cx = (field.clientWidth / 2 - graphView.x) / s,
    cy = (field.clientHeight / 2 - graphView.y) / s;
  closeGraphPopover();
  graphMax.set(on);
  flush();
  document.body.classList.toggle("graph-max", on);
  if (graphView.manualZoom || graphView.moved) {
    graphView.x = field.clientWidth / 2 - cx * s;
    graphView.y = field.clientHeight / 2 - cy * s;
    transformGraph();
  } else {
    fitGraph(graphView.whole);
  }
}
/** Moves the field so that an element of the graph is in it: only as far as needed, or to the middle. */
function reveal(el: Element | null | undefined, middle = false) {
  const field = sure($("graph"));
  if (!el?.isConnected || !field.clientWidth) {
    return;
  }
  // The card of another object may lie over this one.
  if (!el.matches(".open")) {
    closeGraphPopover();
  }
  const f = field.getBoundingClientRect(),
    r = el.getBoundingClientRect(),
    pad = 16;
  const by = (a: number, b: number, from: number, to: number) =>
    middle ? (from + to - a - b) / 2 : a < from + pad ? from + pad - a : b > to - pad ? Math.max(to - pad - b, from + pad - a) : 0;
  const dx = by(r.left, r.right, f.left, f.right),
    dy = by(r.top, r.bottom, f.top, f.bottom - 46);
  if (!dx && !dy) {
    return;
  }
  graphView.x += dx;
  graphView.y += dy;
  graphView.moved = true;
  transformGraph();
}

// Search: by the name, the address and the whole text of an object, however it is cut on screen.
function nodeText(n: GraphNode): string {
  return (n.text ??= [
    visible(n.tag),
    "config" in n ? n.config.server : "",
    n.kind === "rule" ? ruleCondition(n.rule) : "",
    n.kind === "action" ? n.detail : configObject(model.v?.objects, n.id)?.value,
  ]
    .filter(Boolean)
    .join("\n")
    .toLowerCase());
}
function markSearch() {
  const text = search.v.text,
    was = search.v.hits[search.v.at],
    hits = text
      ? [...graphView.el.keys()].flatMap((id) => {
          const n = graphNode(id);
          return n && nodeText(n).includes(text) ? [n.id] : [];
        })
      : [];
  if (text || search.v.hits.length) {
    search.set({ text, hits, at: hits.length ? Math.max(0, hits.indexOf(was ?? "")) : -1 });
  }
  showHits();
}
function showHits() {
  const { text, hits, at } = search.v,
    found = new Set<string | undefined>(hits);
  sure($("graph-world")).classList.toggle("searching", !!text);
  for (const [id, e] of graphView.el) {
    e.classList.toggle("match", found.has(id));
    e.classList.toggle("current", id === hits[at]);
  }
}
export function searchGraph(wanted: string): void {
  const text = wanted.trim().toLowerCase();
  search.v.at = -1;
  search.v.hits = [];
  search.set({ text, hits: [], at: -1 });
  // What is folded has no card to point at.
  if (graphView.quiet > FOLD_AT && !graphView.expanded) {
    renderGraph(true);
  } else {
    markSearch();
  }
  if (text) {
    stepSearch(0);
  }
}
/** Goes to the next object found (1) or the one before it (−1). */
export function stepSearch(by: number): void {
  const { hits, at } = search.v;
  if (!hits.length) {
    return;
  }
  search.set({ ...search.v, at: (at + by + hits.length) % hits.length });
  showHits();
  reveal(graphView.el.get(search.v.hits[search.v.at]), true);
}
// Zooms by `factor` keeping the point (x, y) of the field where it is.
function zoomAt(factor: number, x: number, y: number) {
  graphView.manualZoom = true;
  const old = graphView.scale;
  graphView.scale = Math.max(0.05, Math.min(1.8, old * factor));
  graphView.x = x - ((x - graphView.x) * graphView.scale) / old;
  graphView.y = y - ((y - graphView.y) * graphView.scale) / old;
  transformGraph();
}
export function zoomGraph(factor: number): void {
  const field = sure($("graph"));
  zoomAt(factor, field.clientWidth / 2, field.clientHeight / 2);
}
const fieldPoint = (x: number, y: number): Point => {
  const v = sure($("graph")),
    r = v.getBoundingClientRect();
  return [x - r.left - v.clientLeft, y - r.top - v.clientTop];
};
// Two fingers zoom around the point between them.
const touches = new Map<number, { x: number; y: number }>();
let pinch: { d: number; x: number; y: number } | null = null;
const spread = () => {
  const [a, b] = [...touches.values()];
  return { d: Math.hypot(a.x - b.x, a.y - b.y), x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
};
// How far the graph goes in one direction before its end stands at the edge of the field.
function panBy(dx: number, dy: number) {
  const field = sure($("graph")),
    s = graphView.scale,
    to = (v: number, d: number, size: number, room: number) => {
      const end = room - size * s - 12;
      return size * s + 24 <= room || !d ? v : d < 0 ? Math.min(v, Math.max(v + d, end)) : Math.max(v, Math.min(v + d, 12));
    };
  const x = to(graphView.x, dx, graphView.width, field.clientWidth),
    y = to(graphView.y, dy, graphView.height, field.clientHeight - 40);
  if (x === graphView.x && y === graphView.y) {
    return false;
  }
  graphView.x = x;
  graphView.y = y;
  graphView.moved = true;
  transformGraph();
  return true;
}
type GraphDrag = { pointer: number; startX: number; startY: number; x: number; y: number; moved: boolean };
// Cards are laid out, not placed: the pointer pans the field, from a card too, or reorders a rule.
let graphDrag: GraphDrag | null = null;
export function mountGraph(): void {
  const field = sure($("graph")),
    pop = sure($("gpop"));
  pop.addEventListener("click", (e) => popoverAction(e, pop));
  field.addEventListener("click", (e) => {
    const moved = graphDrag?.moved || graphView.reordered;
    graphView.reordered = false;
    if (moved && e.detail !== 0) {
      return;
    }
    const fold = closest(e, ".gfold");
    if (fold) {
      const tag = fold.dataset.fold ?? "";
      if (!graphView.open.delete(tag)) {
        graphView.open.add(tag);
      }
      renderGraph(true);
      [...field.querySelectorAll<HTMLElement>(".gfold")].find((b) => b.dataset.fold === tag)?.focus({ preventScroll: true });
      return;
    }
    const target = closest(e, "[data-node]"),
      id = target?.dataset.node,
      n = graphNode(id);
    if (target && id === "exit.more") {
      // The button stays under the pointer, wherever the cards around it went.
      const was = target.getBoundingClientRect();
      graphView.expanded = !graphView.expanded;
      renderGraph(true);
      const now = graphView.el.get(id),
        r = now?.getBoundingClientRect();
      if (r) {
        graphView.x += was.left - r.left;
        graphView.y += was.top - r.top;
        graphView.moved = true;
        transformGraph();
        now?.focus({ preventScroll: true });
      }
      return;
    }
    if (!target || !id || !n) {
      closeGraphPopover();
      return;
    }
    if (fresh) {
      fresh = null;
      markSelection();
    }
    if (target.classList.contains("open")) {
      closeGraphPopover();
      return;
    }
    const found = configObject(model.v?.objects, id);
    openPopover(
      sure(field.parentElement),
      target,
      id,
      found?.path || (n.kind === "missing" || n.kind === "outbound" ? n.tag : id),
      nodeNote(n),
      found?.value,
    );
    if (e.detail === 0) {
      pop.querySelector<HTMLElement>("button:not([disabled]):not([hidden])")?.focus();
    }
  });
  field.addEventListener("mouseover", (e) => {
    if (graphDrag?.moved || rowDrag) {
      return;
    }
    const chip = closest(e, ".chip[data-ref]"),
      el = chip || closest(e, "[data-node]"),
      fold = closest(e, ".gfold");
    if (fold) {
      focusFolded(fold);
      return;
    }
    if (!el) {
      clearGraphFocus();
      return;
    }
    focusGraph(chip ? chip.dataset.ref : el.dataset.node, chip);
  });
  field.addEventListener("mouseleave", clearGraphFocus);
  // The wheel moves the graph; with Ctrl, as a pinch on a touchpad sends it, it zooms. At the end of the graph the page scrolls.
  field.addEventListener(
    "wheel",
    (e) => {
      const unit = e.deltaMode === 1 ? 40 : e.deltaMode === 2 ? 400 : 1,
        zoom = e.ctrlKey || e.metaKey;
      if (zoom) {
        e.preventDefault();
        zoomAt(Math.exp((-e.deltaY * unit) / 500), ...fieldPoint(e.clientX, e.clientY));
        return;
      }
      const [dx, dy] = e.shiftKey && !e.deltaX ? [e.deltaY, 0] : [e.deltaX, e.deltaY];
      if (panBy(-dx * unit, -dy * unit) || graphMax.v) {
        e.preventDefault();
      }
    },
    { passive: false },
  );
  // The browser scrolls the field to what gets the focus; the graph is moved instead.
  field.addEventListener("scroll", () => {
    const x = field.scrollLeft,
      y = field.scrollTop;
    if (x || y) {
      graphView.x -= x;
      graphView.y -= y;
      graphView.moved = true;
      transformGraph();
      if (document.activeElement?.closest("#graph-world")) {
        reveal(document.activeElement);
      }
    }
  });
  field.addEventListener("focusin", (e) => {
    const el = closest(e, "[data-node],.gfold");
    if (el && !restoring && el.matches(":focus-visible")) {
      field.scrollTo(0, 0);
      reveal(el);
    }
  });
  field.addEventListener("pointerdown", (e) => {
    graphView.reordered = false;
    if (e.pointerType === "touch") {
      touches.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (touches.size === 2) {
        graphDrag = null;
        pinch = spread();
        e.preventDefault();
        return;
      }
    }
    if (e.button !== 0) {
      return;
    }
    if (startRowDrag(e)) {
      e.preventDefault();
      return;
    }
    window.getSelection()?.removeAllRanges();
    if (!closest(e, "[data-node],.gfold")) {
      e.preventDefault();
      field.focus({ preventScroll: true });
    }
    graphDrag = { pointer: e.pointerId, startX: e.clientX, startY: e.clientY, x: graphView.x, y: graphView.y, moved: false };
  });
  field.addEventListener("pointermove", (e) => {
    if (touches.has(e.pointerId)) {
      touches.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (pinch && touches.size === 2) {
        e.preventDefault();
        const now = spread();
        if (pinch.d) {
          zoomAt(now.d / pinch.d, ...fieldPoint(now.x, now.y));
        }
        pinch = now;
        return;
      }
    }
    if (rowDrag && e.pointerId === rowDrag.pointer) {
      e.preventDefault();
      moveRowDrag(e, rowDrag);
      return;
    }
    if (!graphDrag || e.pointerId !== graphDrag.pointer) {
      return;
    }
    const d = graphDrag,
      dx = e.clientX - d.startX,
      dy = e.clientY - d.startY;
    if (!d.moved && Math.hypot(dx, dy) < 5) {
      return;
    }
    e.preventDefault();
    if (!d.moved) {
      clearGraphFocus();
    }
    d.moved = true;
    field.setPointerCapture(e.pointerId);
    graphView.x = d.x + dx;
    graphView.y = d.y + dy;
    graphView.moved = true;
    transformGraph();
  });
  field.addEventListener(
    "click",
    (e) => {
      if (graphDrag?.moved && e.detail !== 0) {
        e.stopImmediatePropagation();
        e.preventDefault();
      }
    },
    true,
  );
  const untouch = (e: PointerEvent) => {
    touches.delete(e.pointerId);
    if (touches.size < 2) {
      pinch = null;
    }
  };
  field.addEventListener("pointerup", untouch);
  field.addEventListener("pointercancel", untouch);
  field.addEventListener("pointerup", () => {
    if (rowDrag) {
      endRowDrag(rowDrag);
      return;
    }
    const last = graphDrag;
    setTimeout(() => {
      if (graphDrag === last) {
        graphDrag = null;
      }
    }, 0);
  });
  field.addEventListener("pointercancel", () => {
    if (rowDrag) {
      rowDrag.row.classList.remove("dragging");
      rowDrag = null;
      renderGraph(true);
    }
    graphDrag = null;
  });
  field.addEventListener("keydown", (e) => {
    if (e.target !== field || !["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(e.key)) {
      return;
    }
    e.preventDefault();
    graphView.x += e.key === "ArrowLeft" ? 48 : e.key === "ArrowRight" ? -48 : 0;
    graphView.y += e.key === "ArrowUp" ? 48 : e.key === "ArrowDown" ? -48 : 0;
    graphView.moved = true;
    transformGraph();
  });
  field.addEventListener("selectstart", (e) => e.preventDefault());
  field.addEventListener("dragstart", (e) => e.preventDefault());
  new ResizeObserver(() =>
    requestAnimationFrame(() => {
      const w = $("graph-world");
      if (w?.offsetWidth && !graphView.stale && (w.offsetWidth !== graphView.width || w.offsetHeight !== graphView.height)) {
        drawEdges();
      }
      if (!graphView.manualZoom && !graphView.moved) {
        fitGraph(graphView.whole);
      }
      placePopover();
    }),
  ).observe(field);
}
export function selectObject(id: string): void {
  const node = graphNode(id) ?? model.v?.graph.find((n) => n.id === id);
  if (!node) {
    return;
  }
  const found =
      node.kind === "missing"
        ? null
        : configObject(model.v?.objects, node.kind === "action" ? `${node.section}.rules[${node.users[0]}]` : id),
    text = found?.value ?? "";
  if (form.v.id !== id || !formDirty()) {
    form.set({ id, base: text, text });
  }
  graphSelected = id;
  markSelection();
  selection.set({ node, found });
}
