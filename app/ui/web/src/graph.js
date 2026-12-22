import { flush } from 'solid-js';
import { T, counted } from './i18n.js';
import { esc, list } from './util.js';
import { snap, draft, model, view, sourceMode, action, api, toast, setDraft, preview, busy, box } from './store.js';

const $ = id => document.getElementById(id);
export const zoomLabel = box('100%');
export const graphMax = box(false);
export const selection = box(null);
let graphSelected = null;

// The section with the graph or its source in view; edges are measured only when it is shown.
export function openConfig(source) {
  if (source) maximizeGraph(false);
  view.set('config'); sourceMode.set(source); flush();
  if (!source) drawEdges();
}

// The API graph describes reload dependencies. This view lays configured objects out in
// three columns (inputs, rules, outputs) without changing that graph or the runtime router.
export const graphView = { x: 0, y: 0, scale: 1, width: 0, height: 0, nodes: new Map(), rows: [], edges: [], el: new Map(), fitted: false, expanded: false, signature: '', open: new Set(), foldY: new Map() };
export const graphNode = id => graphView.nodes.get(id);
export const graphNodeExists = id => !!graphNode(id) || !!model.v?.graph.some(n => n.id === id);
export const GROUP_TYPES = ['group'];
// A group a person chooses in: no rank, or `manual` with or without a default.
const isManual = c => !c.rank || c.rank === 'manual' || !!c.rank.manual;
const groupDefault = c => c.rank?.manual?.default || c.members?.[0] || '';
export const rankName = c => !c.rank ? 'manual' : typeof c.rank === 'string' ? c.rank : Object.keys(c.rank)[0];
export const CONTINUING = { route: ['sniff', 'resolve', 'route-options'], dns: ['evaluate', 'route-options'] };
const TERMINAL_ACTIONS = ['reject', 'predefined', 'respond'];
const COL_W = 150, MIN_GAP = 28, LANE = 8, STACK_GAP = 22, FOLD_AT = 8, MEMBERS_SHOWN = 5;
// Endpoints (wireguard) are routed to like outbounds.
const exits = cfg => [...(cfg?.outbounds || []), ...(cfg?.endpoints || [])];
function outboundConfig(node) {
  if (node.kind !== 'outbound') return undefined;
  return exits(model.v?.config).find((o, i) => (o.tag || String(i)) === node.tag);
}
const ruleActionFields = new Set(['action','outbound','server','server_name','method','no_drop','sniffer','timeout','override_destination','strategy','disable_cache','disable_optimistic_cache','rewrite_ttl','client_subnet','remove_client_subnet','rcode','answer','ns','extra','tag','race','speculative','fallback_delay','udp','tls','interfaces','override_address','override_port']);
function ruleFields(rule) {
  return Object.entries(rule).filter(([k,v]) => !ruleActionFields.has(k) && !['type','mode','rules','invert'].includes(k) && v !== false && v != null && (!Array.isArray(v) || v.length));
}
function ruleCondition(rule) {
  if (rule.type === 'logical') {
    const children = (rule.rules || []).map(r => '(' + ruleCondition(r) + ')');
    return (rule.invert ? 'NOT ' : '') + (children.join(rule.mode === 'and' ? ' AND ' : ' OR ') || T('Любое'));
  }
  const summary = ruleFields(rule).map(([k,v]) => `${k}: ${list(v).map(x => typeof x === 'object' ? JSON.stringify(x) : x).join(', ')}`).join(' · ');
  return (rule.invert ? 'NOT ' : '') + (summary || T('Любое'));
}
function conditionHtml(rule) {
  if (rule.type === 'logical') return `${rule.invert ? 'NOT ' : ''}<span class="k">logical</span> ${esc((rule.mode || 'and').toUpperCase())} · ${(rule.rules || []).length} ${T('условий')}`;
  const fields = ruleFields(rule);
  if (!fields.length) return T('<span class="k">любое</span>');
  return (rule.invert ? 'NOT ' : '') + fields.map(([k,v]) => `<span class="k">${esc(k)}</span> ${esc(list(v).map(x => typeof x === 'object' ? JSON.stringify(x) : x).join(', '))}`).join(' <span class="k">·</span> ');
}
export function dnsServerType(config) {
  return config?.type || (config?.address === 'fakeip' ? 'fakeip' : config?.address?.split('://')[0]) || 'dns';
}
function groupChoices(node) {
  const config = outboundConfig(node);
  if (!config || !GROUP_TYPES.includes(config.type)) return null;
  const live = snap.v && model.v?.config && draft.v === snap.v.source && snap.v.groups.find(g => g.tag === node.tag);
  const selected = groupDefault(config), configured = isManual(config) && selected ? [selected] : [];
  const chosen = network => live ? live.chosen?.[network] || [live[network]].filter(Boolean) : configured;
  return { config, live, tcp: chosen('tcp'), udp: chosen('udp') };
}
// Whether a member takes connections now, and for which network when only for one.
function memberState(choice, tag) {
  const tcp = !!choice?.tcp.includes(tag), udp = !!choice?.udp.includes(tag);
  return { kind: tcp || udp ? 'sel' : 'cand', net: tcp === udp ? '' : tcp ? 'TCP' : 'UDP' };
}
// A large group shows its chosen members first and at most MEMBERS_SHOWN of them until opened.
function foldMembers(n) {
  const order = [...n.members.filter(m => m.kind === 'sel'), ...n.members.filter(m => m.kind !== 'sel')];
  const shown = new Set(n.members.length <= MEMBERS_SHOWN || graphView.open.has(n.tag) ? order : order.slice(0, MEMBERS_SHOWN));
  n.members.forEach(m => m.folded = !shown.has(m));
  return order.filter(m => shown.has(m));
}

function buildModel() {
  const cfg = model.v?.config || {}, backend = new Map((model.v?.graph || []).map(n => [n.id, n]));
  const nodes = new Map(), rows = [], edges = [];
  const add = n => { const node = { dependencies: [], unresolved: [], ...backend.get(n.id), ...n }; nodes.set(n.id, node); return node; };
  for (const [i, c] of (cfg.inbounds || []).entries()) add({ id: `inbound[${c.tag || i}]`, kind: 'inbound', tag: c.tag || String(i), config: c, area: 'in' });
  for (const [i, c] of (cfg.route?.rule_set || []).entries()) add({ id: `rule-set[${c.tag || i}]`, kind: 'rule-set', tag: c.tag || String(i), config: c, area: 'sets' });
  for (const [i, c] of exits(cfg).entries())
    add({ id: `outbound[${c.tag || i}]`, kind: 'outbound', tag: c.tag || String(i), config: c, area: 'exit', group: GROUP_TYPES.includes(c.type) });
  for (const [i, c] of (cfg.dns?.servers || []).entries()) add({ id: `dns-server[${c.tag || i}]`, kind: 'dns-server', tag: c.tag || String(i), config: c, section: 'dns', path: ['servers', i], area: 'dns' });
  const missing = (area, tag) => {
    const id = `${area === 'dns' ? 'missing-dns' : 'missing'}[${tag}]`;
    if (!nodes.has(id)) add({ id, kind: 'missing', tag, area });
    return id;
  };
  const outTarget = tag => nodes.has(`outbound[${tag}]`) ? `outbound[${tag}]` : missing('exit', tag);
  const dnsTarget = tag => nodes.has(`dns-server[${tag}]`) ? `dns-server[${tag}]` : missing('dns', tag);
  // One card per distinct action with its parameters: reject and reject·drop stay apart.
  const actions = new Map();
  const actionTarget = (section, rule, i) => {
    const params = Object.entries(rule).filter(([k]) => ruleActionFields.has(k) && k !== 'outbound' && k !== 'server');
    const key = section + JSON.stringify(params);
    if (!actions.has(key)) {
      const id = `${section}.action[${i}]`; actions.set(key, id);
      add({ id, kind: 'action', section, path: ['rules', i], rule, tag: rule.action, detail: rule.method || rule.rcode || '', area: section === 'dns' ? 'dns' : 'exit', users: [] });
    }
    const id = actions.get(key); nodes.get(id).users.push(i); return id;
  };
  const defaults = { route: cfg.route?.final || (cfg.outbounds?.[0] && (cfg.outbounds[0].tag || '0')), dns: cfg.dns?.final || (cfg.dns?.servers?.[0] && (cfg.dns.servers[0].tag || '0')) };
  for (const section of ['route', 'dns']) {
    if (!backend.has(section)) continue; // Do not manufacture implicit config sections.
    const config = cfg[section] || {}, target = section === 'dns' ? dnsTarget : outTarget;
    for (const [i, rule] of (config.rules || []).entries()) {
      const action = rule.action || 'route', id = `${section}.rules[${i}]`;
      let to = null, kind = section === 'dns' ? 'dns' : 'route';
      if (action === 'hijack-dns') { to = backend.has('dns') ? 'dns-entry' : null; kind = 'dns'; }
      else if (['route', 'bypass', 'evaluate'].includes(action)) to = target(section === 'dns' ? rule.server || defaults.dns : rule.outbound || defaults.route);
      else if (TERMINAL_ACTIONS.includes(action)) { to = actionTarget(section, rule, i); if (action === 'reject') kind = 'reject'; }
      const references = [];
      const collect = r => { references.push(...list(r.rule_set).map(tag => `rule-set[${tag}]`)); for (const child of r.rules || []) collect(child); };
      collect(rule);
      rows.push(add({ id, kind: 'rule', section, path: ['rules', i], index: i, rule, action, continuing: CONTINUING[section].includes(action), to, edgeKind: kind,
        dependencies: [...new Set([...references, ...(to && to !== 'dns-entry' ? [to] : [])])] }));
      if (to) edges.push({ from: id, to, kind });
    }
    const id = `${section}.final`, selected = defaults[section], to = selected ? target(selected) : null;
    rows.push(add({ id, kind: 'final', section, auto: !config.final, title: selected || (section === 'route' ? 'direct' : T('авто')), to, dependencies: to ? [to] : [] }));
    if (to) edges.push({ from: id, to, kind: 'final' });
  }
  const firstRoute = rows.find(r => r.section === 'route');
  for (const n of nodes.values()) if (n.kind === 'inbound') {
    const to = firstRoute ? firstRoute.id : defaults.route ? outTarget(defaults.route) : null;
    if (to) edges.push({ from: n.id, to, kind: 'input' });
  }
  // Group members: the live (or configured) choice is drawn, the rest stay chips. Layout
  // uses only the configured default, so a live selection moves links, never cards.
  for (const n of nodes.values()) if (n.group) {
    const choice = groupChoices(n), live = choice?.live, delays = new Map((live?.delays || []).map(d => [d.tag, d.ms]));
    const configured = isManual(n.config) ? groupDefault(n.config) : '';
    n.choice = choice;
    n.members = (n.config.members || []).map(tag => ({ tag, to: outTarget(tag), weak: tag !== configured, ...memberState(choice, tag), ms: delays.get(tag) }));
    foldMembers(n);
  }
  const referenced = new Set(edges.map(e => e.to));
  for (const n of nodes.values()) for (const m of n.members || []) referenced.add(m.to);
  for (const n of nodes.values()) n.unused = n.area === 'exit' && n.kind !== 'action' && !referenced.has(n.id);
  // Large subscriptions: leaves no rule targets and no group selects fold into one card.
  const selected = new Set([...nodes.values()].flatMap(n => (n.members || []).filter(m => m.kind === 'sel').map(m => m.to)));
  const ruleTargets = new Set(edges.map(e => e.to));
  const quiet = [...nodes.values()].filter(n => n.area === 'exit' && !n.group && n.kind === 'outbound' && !ruleTargets.has(n.id) && !selected.has(n.id));
  graphView.folded = !graphView.expanded && quiet.length > FOLD_AT ? new Set(quiet.map(n => n.id)) : new Set();
  graphView.nodes = nodes; graphView.rows = rows; graphView.edges = edges;
}

function cardHtml(n) {
  const c = n.config || {}, attrs = `data-node="${esc(n.id)}" class="gcard`;
  const line = (title, type) => `<span class="gline"><b>${esc(title)}</b><span class="t">${esc(type)}</span></span>`;
  const chip = (text, ref, cls = 'dep', title = '') => `<span class="chip ${cls}"${ref ? ` data-ref="${esc(ref)}"` : ''}${title ? ` title="${esc(title)}"` : ''}>${esc(text)}</span>`;
  const invalid = n.unresolved?.length ? ' invalid' : '';
  if (n.kind === 'inbound') return `<button ${attrs} inbound${invalid}">${line(n.tag, c.type || '')}<span class="t">${esc(c.listen_port ? `${c.listen || '::'}:${c.listen_port}` : '')}${c.network ? ' · ' + esc(list(c.network).join(', ')) : ''}</span></button>`;
  if (n.kind === 'missing') return `<button ${attrs} missing invalid">${line(n.tag, T('не найден'))}</button>`;
  if (n.kind === 'action') return `<button ${attrs} action${n.tag === 'reject' ? ' reject' : ''}">${line(n.tag, n.detail)}<span class="t">${T('правила')} ${n.users.join(', ')}</span></button>`;
  if (n.kind === 'dns-server') {
    const type = dnsServerType(c), chips = [];
    const dial = c.dial || {};
    if (dial.detour) chips.push(chip('detour: ' + dial.detour, `outbound[${dial.detour}]`));
    if (dial.domain_resolver) chips.push(chip('resolver: ' + (dial.domain_resolver.server || dial.domain_resolver), ''));
    if (type === 'fakeip') for (const i of graphView.nodes.values()) if (i.kind === 'inbound' && ['tproxy', 'tun', 'redirect'].includes(i.config?.type)) chips.push(chip(T`домен → route.rules (${i.tag})`, i.id, 'dep', T('FakeIP восстанавливает домен до route.rules')));
    const where = type === 'fakeip' ? [c.inet4_range, c.inet6_range].filter(Boolean).join(' · ') : c.server || c.address || '';
    return `<button ${attrs} dnss${invalid}">${line(n.tag, type + (where ? ' · ' + where : ''))}${chips.length ? `<span class="chips">${chips.join('')}</span>` : ''}</button>`;
  }
  if (n.group) {
    const shown = foldMembers(n), folded = n.members.filter(m => m.folded), open = graphView.open.has(n.tag);
    const chips = shown.map(m => chip(`${m.tag}${m.ms != null ? ' ' + m.ms + 'ms' : ''}${m.net ? ' · ' + m.net : ''}`, m.to, m.kind === 'sel' ? 'on' : '', m.kind === 'sel' ? T('выбран') : T('кандидат')));
    const pending = n.choice && !n.choice.tcp.length && !n.choice.udp.length ? T('<span class="t">выбор не определён</span>') : '';
    // A button may not hold a button: the toggle is laid over the space the card keeps for it.
    const fold = n.members.length > MEMBERS_SHOWN ? `<button type="button" class="gfold" data-fold="${esc(n.tag)}" aria-expanded="${open}" ${open ? `aria-label="${T('Свернуть участников группы')} ${esc(n.tag)}">${T('свернуть')}` : `aria-label="${T('Ещё')} ${folded.length} ${T('участников группы')} ${esc(n.tag)}" title="${esc(folded.map(m => m.tag).join(', '))}">${T('ещё')} ${folded.length}`}</button>` : '';
    return `<button ${attrs} group${fold ? ' folds' : ''}${n.unused ? ' unused' : ''}${invalid}">${line(n.tag, c.type)}${pending}<span class="chips">${chips.join('')}</span></button>${fold}`;
  }
  const where = c.server ? `${c.server}${c.server_port ? ':' + c.server_port : ''}` : '';
  const chips = [];
  if (n.subscription) chips.push(chip(T('подписка: ') + n.subscription, '', 'dep', T('Сервер подписки: состав меняется при обновлении')));
  if (c.detour) chips.push(chip('detour: ' + c.detour, `outbound[${c.detour}]`));
  const detour = chips.length ? `<span class="chips">${chips.join('')}</span>` : '';
  return `<button ${attrs} leaf${n.unused ? ' unused' : ''}${invalid}">${line(n.tag, c.type || n.kind)}${where ? `<span class="t">${esc(where)}</span>` : n.unused ? T('<span class="t">не используется</span>') : ''}${detour}</button>`;
}
function rowHtml(n) {
  const demo = !!snap.v?.demo;
  if (n.kind === 'final') return `<button class="grow final${n.to ? '' : ' noport'}" data-node="${esc(n.id)}"><span class="gi">∗</span><span class="gc"><span class="k">final — ${n.section === 'dns' ? T('резолвер по умолчанию') : T('всё остальное')}</span></span><span class="pill">${esc(n.title)}${n.auto ? T(' · авто') : ''}</span></button>`;
  const pill = n.continuing && !n.to ? `<span class="pill cont">${esc(n.action)} ↓</span>`
    : n.action === 'hijack-dns' ? '<span class="pill dns">hijack-dns</span>'
    : n.edgeKind === 'reject' ? `<span class="pill rej">reject${n.rule.method ? ' · ' + esc(n.rule.method) : ''}</span>`
    : TERMINAL_ACTIONS.includes(n.action) ? `<span class="pill">${esc(n.action)}</span>`
    : `<span class="pill" title="${esc(graphNode(n.to)?.tag || '')}">${esc(graphNode(n.to)?.tag || '')}${n.continuing ? ' ↓' : ''}</span>`;
  const cls = ['grow', n.to ? '' : 'noport', n.action === 'hijack-dns' ? 'toleft' : '', graphNode(n.to)?.kind === 'missing' ? 'invalid' : ''].filter(Boolean).join(' ');
  return `<button class="${cls}" data-node="${esc(n.id)}" title="${esc(ruleCondition(n.rule))}"><span class="gi${demo ? '' : ' grip'}"${demo ? '' : ' title="' + T('Перетащите, чтобы изменить порядок') + '"'}>${n.index}</span><span class="gc">${conditionHtml(n.rule)}</span>${pill}</button>`;
}
export function renderGraph(keepView = false) {
  if (!model.v?.graph) return;
  closeGraphPopover();
  buildModel();
  $('graph').innerHTML = '<div class="graph-world" id="graph-world"></div>';
  const world = $('graph-world'), nodes = [...graphView.nodes.values()];
  const of = area => nodes.filter(n => n.area === area && !graphView.folded.has(n.id));
  const rows = section => graphView.rows.filter(r => r.section === section);
  const block = (cls, title, note, body) => `<section class="gblock ${cls}"><header><b>${title}</b><span>${note}</span><span class="draft" hidden>${T('порядок изменён · черновик')}</span></header>${body}</section>`;
  const exit = of('exit'), dnsOut = of('dns'), inputs = of('in'), sets = of('sets');
  if (graphView.folded.size) exit.push({ id: 'exit.more', kind: 'more' });
  const parts = [];
  if (inputs.length || sets.length) parts.push(`<div class="gcol1">${inputs.length ? block('gb-in', T('Входы'), String(inputs.length), inputs.map(cardHtml).join('')) : ''}${sets.length ? block('gb-sets', 'Rule sets', String(sets.length), `<div class="gsets">${sets.map(n => `<button class="gset" data-node="${esc(n.id)}">${esc(n.tag)}${n.config.type === 'remote' ? '<span class="rem" title="remote">↓</span>' : ''}</button>`).join('')}</div>`) : ''}</div>`);
  for (const section of ['route', 'dns']) {
    const r = rows(section); if (!r.length) continue;
    const count = counted(r.length - 1, T('правило'), T('правила'), T('правил'));
    const finalRow = r.at(-1);
    parts.push(block(`gb-${section}`, `${section}.rules`, `${count} · final → ${esc(finalRow.title)}`, `<div class="grows" data-section="${section}">${r.map(rowHtml).join('')}</div>`));
  }
  if (exit.length) parts.push(block('gb-exit', T('Выходы'), String(exit.length), `<div class="xarea">${exit.map(n => n.kind === 'more' ? `<button class="gcard leaf more" data-node="exit.more">${T('ещё')} ${counted(graphView.folded.size, T('выход'), T('выхода'), T('выходов'))}<span class="t">${T('не выбраны и без правил · показать')}</span></button>` : cardHtml(n)).join('')}</div>`));
  const dnsOrder = n => Math.min(...graphView.edges.filter(e => e.to === n.id).map(e => graphNode(e.from)?.index ?? 1e3), 1e3);
  if (dnsOut.length) parts.push(block('gb-dsrv', T('DNS-серверы'), 'dns.upstreams · ' + nodes.filter(n => n.kind === 'dns-server').length, dnsOut.sort((a, b) => (a.kind === 'action' ? -1 : 0) - (b.kind === 'action' ? -1 : 0) || dnsOrder(a) - dnsOrder(b)).map(cardHtml).join('')));
  world.innerHTML = `<span class="ghead gh-in">${T('Вход')}</span><span class="ghead gh-rules">${T('Правила')}</span><span class="ghead gh-exit">${T('Выход')}</span>${parts.join('')}<div id="gpop" class="gpop" hidden></div>`;
  if (!nodes.length) world.innerHTML = T('<p class="graph-empty">Нет настроенных компонентов. Откройте исходник, чтобы добавить конфигурацию.</p>');
  graphView.el = new Map([...world.querySelectorAll('[data-node]')].map(e => [e.dataset.node, e]));
  // Corridor between rules and outputs widens with the number of distinct targets.
  const targets = new Set(graphView.edges.filter(e => graphNode(e.to)?.area === 'exit').map(e => e.to));
  world.style.gridTemplateColumns = `220px 104px 380px ${Math.max(110, 40 + 10 * targets.size)}px auto`;
  graphView.fitted = keepView && graphView.fitted;
  graphView.signature = groupSignature();
  if (graphSelected && (graphNode(graphSelected) || model.v?.graph.some(n => n.id === graphSelected))) selectObject(graphSelected);
  else if (graphSelected) { graphSelected = null; selection.set(null); }
  transformGraph(); drawEdges();
}
function groupSignature() {
  return JSON.stringify([...graphView.nodes.values()].filter(n => n.group).map(n => n.members.map(m => [m.tag, m.kind, m.ms, m.net, m.folded])));
}
// Live group choices and delays change chips and edges, not the configuration.
export function updateGraphGroups() {
  if (!$('graph-world') || !model.v?.config) return;
  for (const n of graphView.nodes.values()) if (n.group) {
    const choice = groupChoices(n), delays = new Map((choice?.live?.delays || []).map(d => [d.tag, d.ms]));
    n.members = n.members.map(m => ({ ...m, ...memberState(choice, m.tag), ms: delays.get(m.tag) }));
    foldMembers(n);
  }
  if (groupSignature() !== graphView.signature) renderGraph(true);
}

// Geometry is measured from the DOM in world units (the world is CSS-scaled).
function rel(el) {
  const r = el.getBoundingClientRect(), w = $('graph-world').getBoundingClientRect(), s = graphView.scale;
  return { l: (r.left - w.left) / s, t: (r.top - w.top) / s, r: (r.right - w.left) / s, b: (r.bottom - w.top) / s, cy: ((r.top + r.bottom) / 2 - w.top) / s };
}
function segmentsOf(lines) {
  const segs = [];
  for (const L of lines) for (let i = 0; i < L.pts.length - 1; i++) segs.push({ bus: L.bus, a: L.pts[i], b: L.pts[i + 1] });
  return segs;
}
// Horizontal segments that pass over another bus's vertical segment get a line jump.
function crossings(segs) {
  const out = [];
  for (const h of segs) {
    if (h.a[1] !== h.b[1]) continue;
    const y = h.a[1], x1 = Math.min(h.a[0], h.b[0]), x2 = Math.max(h.a[0], h.b[0]);
    for (const v of segs) {
      if (v.bus === h.bus || v.a[0] !== v.b[0]) continue;
      const x = v.a[0], y1 = Math.min(v.a[1], v.b[1]), y2 = Math.max(v.a[1], v.b[1]);
      if (x > x1 + 8 && x < x2 - 8 && y > y1 + 1 && y < y2 - 1) out.push({ h, x });
    }
  }
  return out;
}
// One vertical corridor [xL, xR]: hops to the same target share a lane (bus); lane order
// minimises crossings, hidden candidate hops weighing least.
function corridor(hops, xL, xR) {
  const buses = new Map();
  for (const h of hops) { if (!buses.has(h.bus)) buses.set(h.bus, { bus: h.bus, ty: h.ty, hops: [] }); buses.get(h.bus).hops.push(h); }
  const B = [...buses.values()];
  const build = order => {
    const lanes = new Map(order.map((b, i) => [b.bus, order.length === 1 ? (xL + xR) / 2 : xL + i * (xR - xL) / (order.length - 1)]));
    return hops.map(h => {
      const lx = lanes.get(h.bus); h.lane = lx;
      h.pts = Math.abs(h.sy - h.ty) < 1 ? [[h.sx, h.sy], [h.tx, h.ty]] : [[h.sx, h.sy], [lx, h.sy], [lx, h.ty], [h.tx, h.ty]];
      return { bus: h.bus, kind: h.kind, pts: h.pts };
    });
  };
  const cost = order => { const l = build(order); return crossings(segmentsOf(l.filter(x => x.kind !== 'cand'))).length * 10 + crossings(segmentsOf(l)).length; };
  let best = null;
  for (const start of [[...B].sort((a, b) => a.ty - b.ty), [...B].sort((a, b) => b.ty - a.ty)]) {
    let order = start, c = cost(order), improved = true;
    while (improved) {
      improved = false;
      for (let i = 0; i < order.length - 1; i++) {
        const next = [...order]; [next[i], next[i + 1]] = [next[i + 1], next[i]];
        const nc = cost(next); if (nc < c) { order = next; c = nc; improved = true; }
      }
    }
    if (!best || c < best.c) best = { order, c };
  }
  build(best.order);
  const dots = [];
  for (const b of B) {
    const visible = b.hops.filter(h => h.kind !== 'cand' && Math.abs(h.sy - h.ty) >= 1);
    const ys = [...new Set(visible.map(h => h.sy))];
    if (ys.length < 2) continue;
    const far = ys.reduce((a, y) => Math.abs(y - b.ty) > Math.abs(a - b.ty) ? y : a);
    for (const y of ys) if (y !== far) { const h = visible.find(h => h.sy === y); dots.push({ x: h.lane, y, kind: h.kind, src: h.src, tgt: h.tgt }); }
  }
  return dots;
}

// Outputs: a layered layout. A group sits left of everything it contains (rank = longest
// containment chain down to an outbound; column = maxRank − rank). A group with exactly one
// container may instead sit right under it (a short arrow down); that variant is kept only
// if it makes the block smaller. Edges that skip columns take a channel slot per (target,
// column). Columns are packed from the top, then aligned with their neighbours only within
// the height the tallest column already needs.
function layoutExit() {
  const area = $('graph-world').querySelector('.xarea'); if (!area) return null;
  const cards = [...area.querySelectorAll('[data-node]')], ids = new Set(cards.map(c => c.dataset.node));
  const members = new Map();
  for (const id of ids) { const n = graphNode(id); if (n?.group) members.set(id, n.members.filter(m => ids.has(m.to))); }
  const containers = new Map();
  for (const [g, ms] of members) for (const m of ms) if (members.has(m.to)) containers.set(m.to, [...(containers.get(m.to) || []), g]);
  for (const c of cards) c.style.width = COL_W + 'px';
  const heights = new Map(cards.map(c => [c.dataset.node, c.offsetHeight]));
  const sources = graphView.edges.filter(e => ids.has(e.to) && !ids.has(e.from) && graphView.el.has(e.from));
  const rows = new Map(sources.map(e => [e.from, rel(graphView.el.get(e.from)).cy]));
  const areaBox = rel(area);

  const stacks = new Map();
  for (const [g, ms] of members) {
    if (stacks.has(g) && stacks.has(stacks.get(g))) continue; // at most three cards per stack
    const pick = [...ms].sort((a, b) => a.weak - b.weak).find(m => members.has(m.to) && containers.get(m.to).length === 1 && !stacks.has(m.to) && m.to !== g);
    if (pick) stacks.set(pick.to, g);
  }
  const plain = plan(new Map()), stacked = stacks.size ? plan(stacks) : null;
  const best = stacked && stacked.width * stacked.height <= plain.width * plain.height ? stacked : plain;
  graphView.foldY = new Map();
  for (const i of best.items.values()) if (i.card) {
    i.card.style.left = (i.l - areaBox.l) + 'px'; i.card.style.top = (i.top - areaBox.t) + 'px'; i.card.classList.toggle('invalid', best.cyclic.has(i.id) || i.card.classList.contains('missing'));
    const fold = i.card.nextElementSibling?.classList.contains('gfold') ? i.card.nextElementSibling : null;
    if (fold) {
      const top = i.top + i.h - fold.offsetHeight - 5;
      fold.style.left = (i.l - areaBox.l + 8) + 'px'; fold.style.top = (top - areaBox.t) + 'px'; fold.style.width = (COL_W - 14) + 'px';
      graphView.foldY.set(i.id, top + fold.offsetHeight / 2);
    }
  }
  area.style.width = best.width + 'px'; area.style.height = best.height + 'px';
  return best;

  function plan(stacks) {
    stacks = new Map(stacks);
    let rank, cyclic;
    for (;;) {
      rank = new Map(); cyclic = new Set();
      const visiting = new Set();
      // A membership cycle is invalid config; it is marked and kept out of the ranking.
      const rankOf = id => {
        if (rank.has(id)) return rank.get(id);
        if (visiting.has(id)) { cyclic.add(id); return 0; }
        visiting.add(id);
        const m = members.get(id);
        const r = m ? Math.max(0, ...m.map(x => rankOf(x.to) + (stacks.get(x.to) === id ? 0 : 1))) : 0;
        visiting.delete(id); rank.set(id, r); return r;
      };
      for (const id of ids) rankOf(id);
      // A stack holds only if the container's other members leave it in the child's column.
      const broken = [...stacks].filter(([x, p]) => rank.get(x) !== rank.get(p));
      if (!broken.length) break;
      broken.forEach(([x]) => stacks.delete(x));
    }
    const maxRank = Math.max(0, ...rank.values());
    const colOf = id => graphNode(id)?.kind === 'action' ? 0 : maxRank - rank.get(id);
    const edges = sources.map(e => ({ src: e.from, tgt: e.to, kind: e.kind, from: -1, weak: false }));
    for (const [g, ms] of members) for (const m of ms) {
      const stacked = stacks.get(m.to) === g;
      if (stacked || colOf(m.to) > colOf(g)) edges.push({ src: g, tgt: m.to, kind: m.kind, from: colOf(g), stacked, weak: m.weak, folded: m.folded });
      else cyclic.add(g);
    }
    const items = new Map(), y = new Map(rows);
    for (const c of cards) items.set(c.dataset.node, { id: c.dataset.node, col: colOf(c.dataset.node), h: heights.get(c.dataset.node), card: c, preds: [], succs: [], order: items.size });
    for (const e of edges) {
      const chain = [e.src];
      if (!e.stacked) for (let c = e.from + 1; c < colOf(e.tgt); c++) {
        const id = `${e.tgt}@${c}`;
        if (!items.has(id)) items.set(id, { id, col: c, h: 6, dummy: true, soft: true, preds: [], succs: [], order: 1e4 + items.size });
        if (!e.weak) { items.get(id).soft = false; items.get(id).h = 14; }
        chain.push(id);
      }
      chain.push(e.tgt); e.chain = chain;
      if (e.stacked) continue;
      for (let i = 1; i < chain.length; i++) {
        items.get(chain[i]).preds.push({ id: chain[i - 1], soft: e.weak });
        items.get(chain[i - 1])?.succs.push({ id: chain[i], soft: e.weak });
      }
    }
    const cols = Math.max(...[...items.values()].map(i => i.col)) + 1;
    const buses = Array.from({ length: cols }, () => new Set());
    for (const e of edges) if (!e.stacked) for (let i = 1; i < e.chain.length; i++) buses[items.get(e.chain[i]).col].add(e.tgt);
    const colX = [0];
    for (let c = 1; c < cols; c++) colX[c] = colX[c - 1] + COL_W + Math.max(MIN_GAP, 20 + LANE * buses[c].size);
    const childOf = new Map([...stacks].map(([x, p]) => [p, x]));
    const units = [];
    for (const i of items.values()) {
      if (stacks.has(i.id)) continue;
      const ms = [i];
      for (let id = childOf.get(i.id); id && ms.length < 3; id = childOf.get(id)) ms.push(items.get(id));
      let off = 0; for (const m of ms) { m.off = off; off += m.h + STACK_GAP; }
      units.push({ col: i.col, ms, h: off - STACK_GAP, dummy: i.dummy, soft: i.soft, order: i.order });
    }
    const mean = l => l.length ? l.reduce((a, p) => a + y.get(p.id), 0) / l.length : null;
    const want = (u, dir = 'preds', inner = false) => {
      const tops = [];
      for (const m of u.ms) {
        const known = m[dir].filter(p => y.has(p.id) && (!inner || items.has(p.id)));
        const k = mean(known.filter(p => !p.soft)) ?? mean(known);
        if (k != null) tops.push(k - m.off - m.h / 2);
      }
      return tops.length ? tops.reduce((a, b) => a + b) / tops.length : null;
    };
    const place = (u, top) => { u.top = top; for (const m of u.ms) { m.top = top + m.off; y.set(m.id, m.top + m.h / 2); } };
    const spacing = (a, b) => a.dummy || b.dummy ? 6 : 10;
    const top0 = areaBox.t, columns = [];
    for (let c = 0; c < cols; c++) {
      const col = units.filter(u => u.col === c);
      for (const u of col) { const w = want(u); u.key = w == null ? null : w + u.h / 2; }
      // Barycentre order; a straight channel wins ties; nodes nothing points at go last.
      col.sort((a, b) => (a.key ?? 1e9) - (b.key ?? 1e9) || Number(!!(b.dummy && !b.soft)) - Number(!!(a.dummy && !a.soft)) || a.order - b.order);
      let cursor = top0;
      col.forEach((u, k) => { place(u, k ? cursor + spacing(col[k - 1], u) : cursor); cursor = u.top + u.h; });
      columns.push(col);
    }
    const bottom = col => col.length ? col.at(-1).top + col.at(-1).h : top0;
    const H = Math.max(...columns.map(bottom));
    // Alternating sweeps inside the block only: rule rows order the first column, the
    // corridor from the rules bends anyway.
    const rtl = [...columns].reverse();
    for (const [dir, order] of [['succs', rtl], ['preds', columns], ['succs', rtl]]) for (const col of order) {
      col.forEach((u, k) => {
        const w = want(u, dir, true); if (w == null) return;
        const floor = k ? col[k - 1].top + col[k - 1].h + spacing(col[k - 1], u) : top0;
        const t = Math.min(Math.max(w, floor), u.top + H - bottom(col));
        if (t < u.top - .5) place(u, t);
        else if (t > u.top + .5) { const s = t - u.top; for (const v of col.slice(k)) place(v, v.top + s); }
      });
    }
    for (const i of items.values()) { i.l = areaBox.l + colX[i.col]; i.r = i.l + COL_W; }
    return { items, edges, y, cols, colX, cyclic, areaL: areaBox.l, width: colX[cols - 1] + COL_W, height: H - top0 };
  }
}

function pathD(L, hops) {
  const P = L.pts, R = 8, J = 5;
  let d = `M${P[0][0]} ${P[0][1]}`;
  for (let i = 0; i < P.length - 1; i++) {
    const a = P[i], b = P[i + 1], last = i === P.length - 2;
    const dx = Math.sign(b[0] - a[0]), dy = Math.sign(b[1] - a[1]);
    const len = Math.abs(b[0] - a[0]) + Math.abs(b[1] - a[1]);
    const r = last ? 0 : Math.min(R, len / 2, (Math.abs(P[i + 2][0] - b[0]) + Math.abs(P[i + 2][1] - b[1])) / 2);
    if (dy === 0) {
      const xs = [...new Set(hops.filter(h => h.h.a === a && h.h.b === b).map(h => h.x))].sort((p, q) => dx * (p - q));
      for (const x of xs) d += `L${x - dx * J} ${a[1]}A${J} ${J} 0 0 ${dx > 0 ? 1 : 0} ${x + dx * J} ${a[1]}`;
    }
    d += `L${b[0] - dx * r} ${b[1] - dy * r}`;
    if (!last) { const c = P[i + 2]; d += `Q${b[0]} ${b[1]} ${b[0] + Math.sign(c[0] - b[0]) * r} ${b[1] + Math.sign(c[1] - b[1]) * r}`; }
  }
  return d;
}
function simplify(P) {
  const out = [];
  for (const p of P) {
    const last = out.at(-1);
    if (last && Math.abs(last[0] - p[0]) < .5 && Math.abs(last[1] - p[1]) < .5) continue;
    if (out.length >= 2) { const a = out.at(-2); if ((Math.abs(a[0] - last[0]) < .5 && Math.abs(last[0] - p[0]) < .5) || (Math.abs(a[1] - last[1]) < .5 && Math.abs(last[1] - p[1]) < .5)) out.pop(); }
    out.push(p);
  }
  return out;
}
export function drawEdges() {
  const world = $('graph-world');
  if (!world || !$('graph')?.clientWidth || $('graph').closest('[hidden]') || !graphView.nodes.size) return;
  world.querySelector('svg.gedges')?.remove();
  const X = layoutExit(), el = id => graphView.el.get(id), box = id => el(id) && rel(el(id));
  const lines = [], dots = [];
  const route = world.querySelector('.gb-route'), dnsBlock = world.querySelector('.gb-dns'), exit = world.querySelector('.gb-exit'), dsrv = world.querySelector('.gb-dsrv'), inBlock = world.querySelector('.gb-in');
  if (X) {
    const exitBox = rel(exit), start = route ? rel(route).r : inBlock ? rel(inBlock).r : exitBox.l - 120;
    const per = Array.from({ length: X.cols }, () => []);
    for (const e of X.edges) {
      e.hops = [];
      if (e.stacked) { const a = X.items.get(e.src), b = X.items.get(e.tgt), x = a.l + 28; e.hops.push({ pts: [[x, a.top + a.h], [x, b.top - 2]] }); continue; }
      for (let i = 1; i < e.chain.length; i++) {
        const a = e.chain[i - 1], b = X.items.get(e.chain[i]);
        const sy = i === 1 && e.folded ? graphView.foldY.get(a) ?? X.y.get(a) : X.y.get(a);
        const h = { bus: e.tgt, kind: e.kind, src: e.src, tgt: e.tgt, sx: X.items.has(a) ? X.items.get(a).r : box(a).r + 4, sy, tx: b.dummy ? b.l : b.l - 2, ty: X.y.get(b.id) };
        per[b.col].push(h); e.hops.push(h);
      }
    }
    per.forEach((hops, c) => dots.push(...corridor(hops, c ? X.areaL + X.colX[c - 1] + COL_W + 10 : start + 22, c ? X.areaL + X.colX[c] - 10 : exitBox.l - 26)));
    for (const e of X.edges) lines.push({ bus: e.tgt, kind: e.kind, src: e.src, tgt: e.tgt, folded: e.folded, pts: simplify(e.hops.flatMap(h => h.pts)) });
  }
  if (dnsBlock && dsrv) {
    const hops = graphView.edges.filter(e => graphNode(e.to)?.area === 'dns' && el(e.from) && el(e.to)).map(e => { const a = box(e.from), b = box(e.to); return { bus: e.to, kind: ['final', 'reject'].includes(e.kind) ? e.kind : 'dns', src: e.from, tgt: e.to, sx: a.r + 4, sy: a.cy, tx: b.l - 2, ty: b.cy }; });
    dots.push(...corridor(hops, rel(dnsBlock).r + 22, rel(dsrv).l - 26));
    for (const h of hops) lines.push({ bus: h.bus, kind: h.kind, src: h.src, tgt: h.tgt, pts: h.pts });
  }
  if (inBlock && route) {
    const inputs = graphView.edges.filter(e => e.kind === 'input' && el(e.from) && el(e.to)), routeBox = rel(route), lane = rel(inBlock).r + 40;
    for (const e of inputs) { const s = box(e.from), t = box(e.to); lines.push({ bus: 'input', kind: 'input', src: e.from, tgt: e.to, pts: simplify([[s.r, s.cy], [lane, s.cy], [lane, t.cy], [routeBox.l - 2, t.cy]]) }); }
    if (inputs.length > 1) for (const e of inputs.slice(1)) dots.push({ x: lane, y: box(e.from).cy, kind: 'input', src: e.from, tgt: e.to });
  }
  if (route && dnsBlock) {
    const d = rel(dnsBlock), lane = rel(route).l - 34;
    for (const e of graphView.edges.filter(e => e.to === 'dns-entry' && el(e.from))) { const s = box(e.from); lines.push({ bus: 'hijack', kind: 'dns', src: e.from, tgt: 'dns-entry', pts: [[s.l - 4, s.cy], [lane, s.cy], [lane, d.t + 22], [d.l - 2, d.t + 22]] }); }
  }
  const ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns, 'svg');
  svg.classList.add('gedges'); svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('width', world.offsetWidth); svg.setAttribute('height', world.offsetHeight);
  const defs = document.createElementNS(ns, 'defs');
  for (const k of ['route', 'final', 'reject', 'dns', 'input', 'sel', 'cand']) {
    const m = document.createElementNS(ns, 'marker');
    for (const [a, v] of Object.entries({ id: 'gm-' + k, viewBox: '0 0 10 10', refX: '9', refY: '5', markerWidth: '9', markerHeight: '9', orient: 'auto', markerUnits: 'userSpaceOnUse' })) m.setAttribute(a, v);
    const p = document.createElementNS(ns, 'path'); p.setAttribute('d', 'M0 0L10 5L0 10z'); p.classList.add('gtip', 'k-' + k); m.append(p); defs.append(m);
  }
  svg.append(defs);
  const visible = lines.filter(l => l.kind !== 'cand'), hops = crossings(segmentsOf(visible));
  for (const L of [...lines.filter(l => l.kind === 'cand'), ...visible]) {
    if (L.pts.length < 2) continue;
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', pathD(L, L.kind === 'cand' ? [] : hops)); p.setAttribute('class', `edge-line k-${L.kind}`);
    p.setAttribute('marker-end', `url(#gm-${L.kind})`); p.dataset.from = L.src; p.dataset.to = L.tgt; p.dataset.kind = L.kind; if (L.folded) p.dataset.folded = '';
    const title = document.createElementNS(ns, 'title'); title.textContent = `${L.src} → ${L.tgt}`; p.append(title);
    svg.append(p);
  }
  for (const d of dots) {
    const c = document.createElementNS(ns, 'circle');
    c.setAttribute('cx', d.x); c.setAttribute('cy', d.y); c.setAttribute('r', 3.4); c.setAttribute('class', `gjoin k-${d.kind}`);
    c.dataset.from = d.src; c.dataset.to = d.tgt; svg.append(c);
  }
  world.prepend(svg);
  graphView.width = world.offsetWidth; graphView.height = world.offsetHeight;
  if (!graphView.fitted && !restoreGraph()) fitGraph();
  markSelection();
}

// Focus: the element, its edges and, for traffic, the chain of selected members to an outbound.
export function focusGraph(id, chip) {
  clearGraphFocus();
  const world = $('graph-world'); if (!world || !id) return;
  const paths = [...world.querySelectorAll('svg.gedges [data-from]')], mark = el => el?.classList.add('hl');
  const markPath = p => { mark(p); mark(graphView.el.get(p.dataset.from)); mark(graphView.el.get(p.dataset.to)); };
  if (chip) mark(chip);
  if (graphNode(id)?.kind === 'rule-set') {
    for (const r of graphView.rows) if (r.dependencies.includes(id)) mark(graphView.el.get(r.id));
  } else {
    const queue = [];
    for (const p of paths) {
      if (p.dataset.kind === 'cand' && p.dataset.from !== id) continue;
      if (p.dataset.from === id || p.dataset.to === id) { markPath(p); if (p.dataset.from === id && p.dataset.kind !== 'cand') queue.push(p.dataset.to); }
    }
    for (const seen = new Set(); queue.length;) {
      const t = queue.shift(); if (seen.has(t)) continue; seen.add(t);
      for (const p of paths) if (p.dataset.from === t && p.dataset.kind === 'sel') { markPath(p); queue.push(p.dataset.to); }
    }
  }
  mark(graphView.el.get(id));
  world.classList.add('focus');
}
// The members a group keeps folded: their links leave from its «ещё K» row.
function focusFolded(fold) {
  clearGraphFocus();
  const world = $('graph-world'), id = `outbound[${fold.dataset.fold}]`;
  for (const p of world.querySelectorAll('svg.gedges .edge-line[data-folded]')) if (p.dataset.from === id) { p.classList.add('hl'); graphView.el.get(p.dataset.to)?.classList.add('hl'); }
  fold.classList.add('hl'); graphView.el.get(id)?.classList.add('hl');
  world.classList.add('focus');
}
export function clearGraphFocus() { const world = $('graph-world'); if (!world) return; world.classList.remove('focus'); world.querySelectorAll('.hl').forEach(x => x.classList.remove('hl')); }
export function markSelection() {
  for (const [id, e] of graphView.el) { const n = graphNode(id); e.classList.toggle('selected', !!graphSelected && (id === graphSelected || n?.section === graphSelected)); }
}

// Code popovers: any object of the graph or of a connection trace shows the YAML it is written
// as, with its path; editing goes through the object editor.
function configObject(objects, id) {
  const m = /^(route|dns)\.action\[(\d+)\]$/.exec(id), key = m ? `${m[1]}.rules[${m[2]}]` : id;
  const found = objects?.[key] ?? objects?.[key.replace(/^outbound\[/, 'endpoint[')];
  return found ? { id: key, path: found.path, value: found.text } : null;
}
export function closeGraphPopover() { document.querySelectorAll('.gpop').forEach(p => p.hidden = true); document.querySelectorAll('.tgraph').forEach(g => g.style.minHeight = ''); document.querySelectorAll('.gcard.open,.grow.open,.gset.open').forEach(x => x.classList.remove('open')); }
function openPopover(container, anchor, id, title, note, value, scale = 1) {
  closeGraphPopover();
  const pop = container.querySelector(':scope > .gpop'); if (!pop) return;
  pop.innerHTML = `<header><b></b><span></span><button class="gx" aria-label="${T('Закрыть')}">×</button></header><pre></pre><div class="gacts"><button data-act="edit">${snap.v?.demo ? T('Открыть в редакторе') : T('Редактировать')}</button><button data-act="source">${T('Открыть в исходнике')}</button></div>`;
  pop.querySelector('b').textContent = title; pop.querySelector('header span').textContent = note;
  pop.querySelector('pre').textContent = value === undefined ? T('Объекта с этим тегом нет в конфиге.') : value;
  pop.querySelector('[data-act=edit]').hidden = value === undefined;
  const rule = anchor.matches('.grow:not(.final)') && anchor.parentElement.matches('.grows');
  if (rule && !snap.v?.demo) {
    for (const [label, direction, neighbor] of [
      [T('Выше'), -1, anchor.previousElementSibling],
      [T('Ниже'), 1, anchor.nextElementSibling],
    ]) {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = label;
      button.setAttribute('aria-label', T('Переместить правило ') + label.toLowerCase());
      button.dataset.move = direction;
      button.disabled = !neighbor?.matches('.grow:not(.final)');
      pop.querySelector('.gacts').append(button);
    }
  }
  pop.dataset.node = id;
  const a = anchor.getBoundingClientRect(), c = container.getBoundingClientRect();
  pop.style.left = (a.left - c.left) / scale + 'px'; pop.style.top = (a.bottom - c.top) / scale + 6 + 'px'; pop.style.minWidth = Math.max(260, a.width / scale) + 'px';
  pop.hidden = false; anchor.classList.add('open');
  // The trace box scrolls sideways, so an overflowing popover would add a vertical scrollbar:
  // grow the trace to hold it instead, and keep it inside the box horizontally.
  if (container.classList.contains('tgraph')) {
    pop.style.left = Math.max(8, Math.min(pop.offsetLeft, container.scrollWidth - pop.offsetWidth - 8)) + 'px';
    const need = pop.offsetTop + pop.offsetHeight + 16;
    if (need > container.offsetHeight) container.style.minHeight = need + 'px';
  }
}
function popoverAction(e, pop) {
  const act = e.target.closest('[data-act]')?.dataset.act, id = pop.dataset.node;
  const direction = e.target.closest('[data-move]')?.dataset.move;
  if (direction) {
    const row = graphView.el.get(id);
    const neighbor = direction === '-1' ? row?.previousElementSibling : row?.nextElementSibling;
    if (!neighbor?.matches('.grow:not(.final)')) return;
    const before = direction === '-1' ? neighbor : neighbor.nextElementSibling;
    moveDraftRule(id, before?.matches('.grow:not(.final)') ? before.dataset.node : '', neighbor.dataset.node);
  } else if (e.target.closest('.gx')) {
    const focused = pop.contains(document.activeElement);
    const anchor = pop.parentElement.querySelector('.open');
    closeGraphPopover();
    if (focused) anchor?.focus();
  } else if (act === 'edit') { closeGraphPopover(); openConfig(false); if (graphNode(id) || model.v?.graph.some(n => n.id === id)) { selectObject(id); flush(); $('object-editor')?.scrollIntoView({ block: 'nearest' }); ($('object-source') || $('object-title'))?.focus({ preventScroll: true }); } }
  else if (act === 'source') { closeGraphPopover(); openConfig(true); $('source')?.focus(); }
}
function rulePath(n) { return n.kind === 'final' ? `${n.section}.final` : `${n.section}.rules[${n.index}]`; }
function nodeNote(n) {
  if (n.kind === 'rule') return n.rule.rule_set ? 'rule_set: ' + list(n.rule.rule_set).join(', ') : n.continuing ? T('не завершает обработку') : '';
  if (n.kind === 'final') return n.auto ? T('final не задан — первый объект') : '';
  if (n.kind === 'rule-set') { const users = graphView.rows.filter(r => r.dependencies.includes(n.id)).map(rulePath); return users.length ? T('в ') + users.join(', ') : T('не используется'); }
  if (n.kind === 'action') return T('действие правил ') + n.users.join(', ');
  if (n.kind === 'missing') return T('тег не найден');
  if (n.group) { const sel = n.members.filter(m => m.kind === 'sel').map(m => m.tag + (m.net ? ' · ' + m.net : '')); return sel.length ? T('выбран: ') + sel.join(', ') : T('выбор не определён'); }
  return n.unused ? T('не используется') : '';
}
// The trace shows the active configuration: that is what routed the connection.
addEventListener('keydown', e => {
  if (e.key !== 'Escape') return;
  const pop = document.querySelector('.gpop:not([hidden])');
  if (pop || !graphMax.v) {
    const anchor = pop?.contains(document.activeElement) ? pop.parentElement.querySelector('.open') : null;
    closeGraphPopover();
    anchor?.focus();
    return;
  }
  maximizeGraph(false);
  if (!$('graph-view')?.contains(document.activeElement)) $('graph-max')?.focus();
});

// Dragging a rule by its number reorders the rules in the draft; final always stays last.
let rowDrag = null;
function startRowDrag(e) {
  const grip = e.target.closest('.gi.grip'); if (!grip || !snap.v || snap.v.demo || busy.v) return false;
  const row = grip.closest('.grow'), rows = row.closest('.grows');
  rowDrag = { row, rows, section: rows.dataset.section, pointer: e.pointerId, moved: false };
  row.classList.add('dragging'); closeGraphPopover(); clearGraphFocus(); $('graph').setPointerCapture(e.pointerId);
  return true;
}
function moveRowDrag(e) {
  const d = rowDrag; let before = d.rows.querySelector('.grow.final');
  for (const r of d.rows.querySelectorAll('.grow:not(.final)')) {
    if (r === d.row) continue;
    const b = r.getBoundingClientRect();
    if (e.clientY < b.top + b.height / 2) { before = r; break; }
  }
  if (before === d.row || d.row.nextElementSibling === before) return;
  d.rows.insertBefore(d.row, before); d.moved = true;
  d.rows.querySelectorAll('.grow:not(.final) .gi').forEach((g, i) => g.textContent = i);
  drawEdges();
}
function endRowDrag() {
  const d = rowDrag; rowDrag = null; d.row.classList.remove('dragging');
  graphView.reordered = d.moved;
  if (!d.moved) return;
  d.rows.closest('.gblock').querySelector('.draft').hidden = false;
  const next = d.row.nextElementSibling, before = next && !next.classList.contains('final') ? next.dataset.node : '';
  moveDraftRule(d.row.dataset.node, before);
}
function moveDraftRule(id, before, focusId = '') {
  action(async () => {
    const result = await api('move', { source: draft.v, id, before });
    setDraft(result.source);
    toast(T('Порядок правил изменён в черновике'));
    await preview();
    if (focusId && view.v === 'config' && !sourceMode.v) graphView.el.get(focusId)?.focus();
  });
}

function transformGraph() {
  const world = $('graph-world'); if (!world) return;
  $('graph').scrollLeft = 0; $('graph').scrollTop = 0;
  world.style.transform = `translate(${graphView.x}px, ${graphView.y}px) scale(${graphView.scale})`;
  zoomLabel.set(Math.round(graphView.scale * 100) + '%');
}
// Below this a card's text is no longer readable: a larger graph is shown from its inputs
// (top left) and panned, rather than squeezed whole into the field.
export const READABLE_SCALE = .6;
export function fitGraph() {
  const viewport = $('graph'); if (!viewport?.clientWidth || viewport.closest('[hidden]') || !graphView.width) return;
  const fit = Math.min(1, (viewport.clientWidth - 24) / graphView.width, (viewport.clientHeight - 24) / graphView.height);
  graphView.scale = Math.max(READABLE_SCALE, fit);
  graphView.x = Math.max(12, (viewport.clientWidth - graphView.width * graphView.scale) / 2);
  graphView.y = Math.max(12, (viewport.clientHeight - graphView.height * graphView.scale) / 2);
  graphView.fitted = true; graphView.manualZoom = false; graphView.moved = false; transformGraph();
}
// The view a person left is kept in this browser and saved only when the page is left: the
// scale, the position and the opened groups. Another configuration keeps only the scale.
const GRAPH_KEY = 'ours.graph';
let savedGraph = null;
export const setSavedGraph = v => { savedGraph = v; };
try { savedGraph = JSON.parse(localStorage.getItem(GRAPH_KEY)); } catch {}
if (Array.isArray(savedGraph?.open)) graphView.open = new Set(savedGraph.open.filter(t => typeof t === 'string'));
const graphHash = () => { let h = 0; for (const c of [...graphView.nodes.keys()].sort().join('\n')) h = Math.imul(h, 31) + c.charCodeAt(0) | 0; return (h >>> 0).toString(36); };
function restoreGraph() {
  const view = savedGraph?.view, viewport = $('graph'); savedGraph = null;
  if (!view || !Number.isFinite(view.scale) || !viewport.clientWidth) return false;
  graphView.scale = Math.max(.05, Math.min(1.8, view.scale));
  const same = view.graph === graphHash() && Number.isFinite(view.x) && Number.isFinite(view.y);
  const clamp = (v, size, room) => { const a = 12, b = room - size * graphView.scale - 12; return Math.min(Math.max(v, Math.min(a, b)), Math.max(a, b)); };
  graphView.x = same ? clamp(view.x, graphView.width, viewport.clientWidth) : 12;
  graphView.y = same ? clamp(view.y, graphView.height, viewport.clientHeight) : 12;
  graphView.fitted = true; graphView.manualZoom = true; graphView.moved = true; transformGraph();
  return true;
}
function saveGraph() {
  if (!graphView.nodes.size) return;
  const view = graphView.fitted && (graphView.manualZoom || graphView.moved) ? { graph: graphHash(), scale: graphView.scale, x: graphView.x, y: graphView.y } : null;
  try { localStorage.setItem(GRAPH_KEY, JSON.stringify({ view, open: [...graphView.open] })); } catch {}
}
addEventListener('pagehide', saveGraph);
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') saveGraph(); });
// Expanded, the graph takes the whole window above the rest of the page; the point in the
// middle of the field stays in the middle, a fitted graph is fitted again.
export function maximizeGraph(on) {
  const field = $('graph');
  if (graphMax.v === on || !field) return;
  const s = graphView.scale, cx = (field.clientWidth / 2 - graphView.x) / s, cy = (field.clientHeight / 2 - graphView.y) / s;
  closeGraphPopover();
  graphMax.set(on); flush(); document.body.classList.toggle('graph-max', on);
  if (graphView.manualZoom || graphView.moved) { graphView.x = field.clientWidth / 2 - cx * s; graphView.y = field.clientHeight / 2 - cy * s; transformGraph(); }
  else fitGraph();
}
// Zooms by `factor` keeping the point (x, y) of the field where it is.
function zoomAt(factor, x, y) {
  graphView.manualZoom = true;
  const old = graphView.scale;
  graphView.scale = Math.max(.05, Math.min(1.8, old * factor));
  graphView.x = x - (x - graphView.x) * graphView.scale / old;
  graphView.y = y - (y - graphView.y) * graphView.scale / old;
  transformGraph();
}
export function zoomGraph(factor) { zoomAt(factor, $('graph').clientWidth / 2, $('graph').clientHeight / 2); }
const fieldPoint = (x, y) => { const v = $('graph'), r = v.getBoundingClientRect(); return [x - r.left - v.clientLeft, y - r.top - v.clientTop]; };
// Two fingers zoom around the point between them.
const touches = new Map(); let pinch = null;
const spread = () => { const [a, b] = [...touches.values()]; return { d: Math.hypot(a.x - b.x, a.y - b.y), x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 }; };
// Cards are laid out, not placed: the pointer pans the field or reorders a rule.
let graphDrag;
export function traceClick(e) {
  const g = e.target.closest('.tgraph'); if (!g) return;
  const pop = e.target.closest('.gpop');
  if (pop) return popoverAction(e, pop);
  const target = e.target.closest('[data-cfg]');
  if (!target || target.classList.contains('open')) return closeGraphPopover();
  const id = target.dataset.cfg, found = configObject(snap.v.objects, id);
  openPopover(g, target, id, found?.path || id, target.dataset.note || '', found?.value);
}
export function mountGraph() {
  $('graph').addEventListener('click', e => {
    const moved = graphDrag?.moved || graphView.reordered;
    graphView.reordered = false;
    if (moved && e.detail !== 0) return;
    const pop = e.target.closest('.gpop');
    if (pop) return popoverAction(e, pop);
    if (e.target.closest('.gi.grip')) return;
    const fold = e.target.closest('.gfold');
    if (fold) {
      const tag = fold.dataset.fold;
      if (!graphView.open.delete(tag)) graphView.open.add(tag);
      renderGraph(true);
      [...$('graph').querySelectorAll('.gfold')].find(b => b.dataset.fold === tag)?.focus({ preventScroll: true });
      return;
    }
    const target = e.target.closest('[data-node]'), id = target?.dataset.node, n = id && graphNode(id);
    if (!target || !n && id !== 'exit.more') return closeGraphPopover();
    if (id === 'exit.more') { graphView.expanded = true; renderGraph(); return; }
    if (target.classList.contains('open')) return closeGraphPopover();
    const found = configObject(model.v?.objects, id);
    openPopover($('graph-world'), target, id, found?.path || (n.kind === 'missing' ? n.tag : id), nodeNote(n), found?.value, graphView.scale);
    if (e.detail === 0) $('gpop').querySelector('button:not([disabled]):not([hidden])')?.focus();
  });
  $('graph').addEventListener('mouseover', e => {
    if (graphDrag || rowDrag) return;
    const chip = e.target.closest('.chip[data-ref]'), el = chip || e.target.closest('[data-node]'), fold = e.target.closest('.gfold');
    if (fold) return focusFolded(fold);
    if (!el || el.closest('.gpop')) return clearGraphFocus();
    focusGraph(chip ? chip.dataset.ref : el.dataset.node, chip);
  });
  $('graph').addEventListener('mouseleave', clearGraphFocus);
  $('graph').addEventListener('wheel', e => {
    e.preventDefault();
    const delta = e.deltaY * (e.deltaMode === 1 ? 40 : e.deltaMode === 2 ? 400 : 1);
    zoomAt(Math.exp(-delta / 500), ...fieldPoint(e.clientX, e.clientY));
  }, { passive: false });
  $('graph').addEventListener('pointerdown', e => {
    if (e.pointerType === 'touch') {
      touches.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (touches.size === 2) { graphDrag = null; pinch = spread(); e.preventDefault(); return; }
    }
    if (e.button !== 0) return;
    if (startRowDrag(e)) { e.preventDefault(); return; }
    if (e.target.closest('[data-node],#gpop,.gfold')) return;
    e.preventDefault(); window.getSelection()?.removeAllRanges(); $('graph').focus({ preventScroll: true });
    graphDrag = { pointer: e.pointerId, startX: e.clientX, startY: e.clientY, x: graphView.x, y: graphView.y, moved: false };
  });
  $('graph').addEventListener('pointermove', e => {
    if (touches.has(e.pointerId)) {
      touches.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (pinch && touches.size === 2) { e.preventDefault(); const now = spread(); if (pinch.d) zoomAt(now.d / pinch.d, ...fieldPoint(now.x, now.y)); pinch = now; return; }
    }
    if (rowDrag && e.pointerId === rowDrag.pointer) { e.preventDefault(); moveRowDrag(e); return; }
    if (!graphDrag || e.pointerId !== graphDrag.pointer) return;
    const d = graphDrag, dx = e.clientX - d.startX, dy = e.clientY - d.startY;
    if (!d.moved && Math.hypot(dx, dy) < 5) return;
    e.preventDefault(); d.moved = true; $('graph').setPointerCapture(e.pointerId);
    graphView.x = d.x + dx; graphView.y = d.y + dy; graphView.moved = true; transformGraph();
  });
  $('graph').addEventListener('click', e => { if (graphDrag?.moved && e.detail !== 0) { e.stopImmediatePropagation(); e.preventDefault(); } }, true);
  const untouch = e => { touches.delete(e.pointerId); if (touches.size < 2) pinch = null; };
  $('graph').addEventListener('pointerup', untouch);
  $('graph').addEventListener('pointercancel', untouch);
  $('graph').addEventListener('pointerup', () => { if (rowDrag) { endRowDrag(); return; } const last = graphDrag; setTimeout(() => { if (graphDrag === last) graphDrag = null; }, 0); });
  $('graph').addEventListener('pointercancel', () => { if (rowDrag) { rowDrag.row.classList.remove('dragging'); rowDrag = null; renderGraph(); } graphDrag = null; });
  $('graph').addEventListener('keydown', e => {
    if (e.target !== $('graph') || !['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(e.key)) return;
    e.preventDefault(); graphView.x += e.key === 'ArrowLeft' ? 48 : e.key === 'ArrowRight' ? -48 : 0; graphView.y += e.key === 'ArrowUp' ? 48 : e.key === 'ArrowDown' ? -48 : 0; graphView.moved = true; transformGraph();
  });
  $('graph').addEventListener('selectstart', e => e.preventDefault());
  $('graph').addEventListener('dragstart', e => e.preventDefault());
  new ResizeObserver(() => requestAnimationFrame(() => { if (!graphView.manualZoom) fitGraph(); })).observe($('graph'));
}
export function selectObject(id) {
  const node = graphNode(id) || model.v?.graph.find(n => n.id === id); if (!node) return;
  graphSelected = id; markSelection();
  const found = node.kind === 'missing' ? null : configObject(model.v?.objects, node.kind === 'action' ? `${node.section}.rules[${node.users[0]}]` : id);
  selection.set({ node, found });
}
// A connection trace as a cut-down config graph: the inbound, only the rules that were
// evaluated, and the chain that carried the connection (or the final action).
const traceExpanded=new Set();
export const expandTrace=id=>traceExpanded.add(id);
// The rules of a trace, with long runs of misses as `{skip: [...]}` unless `expanded`: the trace
// is about what matched.
export function foldMisses(trace,expanded){
 const out=[];
 for(let i=0;i<trace.length;){
  let j=i;while(j<trace.length&&!trace[j].matched)j++;
  if(j-i>=4&&!expanded){out.push({skip:trace.slice(i,j)});i=j;}
  else for(;i<j;i++)out.push(trace[i]);
  if(i<trace.length)out.push(trace[i++]);
 }
 return out;
}
function ipValue(ip){
 ip=ip.replace(/^\[|\]$/g,'');
 if(ip.includes(':')){const [head,tail='']=ip.split('::'),h=head?head.split(':'):[],t=tail?tail.split(':'):[];if(!ip.includes('::')&&h.length!==8)return null;return{v6:true,n:[...h,...Array(Math.max(0,8-h.length-t.length)).fill('0'),...t].reduce((n,p)=>n*65536n+BigInt(parseInt(p||'0',16)||0),0n)};}
 const p=ip.split('.').map(Number);return p.length===4&&p.every(x=>Number.isInteger(x)&&x>=0&&x<256)?{v6:false,n:p.reduce((n,x)=>n*256n+BigInt(x),0n)}:null;
}
function inRange(ip,cidr){const [base,bits]=cidr.split('/'),a=ipValue(ip),b=ipValue(base);if(!a||!b||a.v6!==b.v6)return false;const width=a.v6?128n:32n,shift=width-BigInt(bits??width);return(a.n>>shift)===(b.n>>shift);}
const hostOf=address=>(/^\[(.*)\]:\d+$/.exec(address)||/^(.*):\d+$/.exec(address)||[,address])[1];
function fakePool(ip){for(const [i,s] of (snap.v.config?.dns?.servers||[]).entries())if(dnsServerType(s)==='fakeip'&&[s.inet4_range,s.inet6_range].some(r=>r&&inRange(ip,r)))return s.tag||String(i);return null;}
// How the destination domain became known before the rules: a FakeIP address taken for its
// domain, a reverse-mapped real address, or a pool address nobody was given (rejected).
function traceStep(c){
 const name=c.domain||hostOf(c.destination||''),card=(cls,title,sub,why,cfg)=>`<div class="gcard dnss${cls}" data-step tabindex="0" role="button" data-cfg="${esc(cfg)}" data-note="${esc(why)}" title="${esc(why)}"><span class="gline"><b>${esc(title)}</b></span><span class="t">${esc(sub)}</span></div>`;
 if(c.fake){const ip=hostOf(c.fake),tag=fakePool(ip);return{html:card('','FakeIP · '+(tag||'fakeip'),`${ip} → ${name}`,T('Клиент подключился к адресу из пула FakeIP; домен восстановлен до правил'),`dns-server[${tag}]`)};}
 if(c.reverse)return{html:card('','reverse mapping',`${c.reverse} → ${name}`,T('Домен восстановлен по последнему DNS-ответу для этого адреса (reverse_mapping)'),'dns.reverse_mapping')};
 const host=hostOf(c.original||''),tag=host&&fakePool(host);
 return tag?{html:card(' invalid','FakeIP · '+tag,T`${host} → запись не найдена`,T('Адрес из пула FakeIP, которого никому не выдавали: соединение закрыто до правил. Включите секцию cache, чтобы записи переживали перезапуск'),`dns-server[${tag}]`),missing:true}:null;
}
export function traceDecision(c){const last=(c.trace||[]).at(-1);return last&&last.matched&&!CONTINUING.route.includes(last.action)?last:null;}
export function traceGraphHtml(c){
 const trace=c.trace||[],decided=traceDecision(c),cfg=snap.v.config||{},step=traceStep(c);
 const ruleText=s=>esc(s).replace(/(^|[ (])([a-z_]+)=/g,'$1<span class="k">$2</span> ');
 const target=a=>/^route\((.*)\)$/.exec(a)?.[1]??a;
 const row=t=>{const cont=CONTINUING.route.includes(t.action),decision=t===decided;
  const pill=!t.matched?T('<span class="pill cont">не совпало</span>'):cont?`<span class="pill cont">${esc(t.action)} ↓</span>`:t.action==='reject'?'<span class="pill rej">reject</span>':t.action==='hijack-dns'?'<span class="pill dns">hijack-dns</span>':`<span class="pill">${esc(target(t.action))}</span>`;
  return `<div class="grow ${t.matched?'hit':'miss'}${decision?' decision':' noport'}" tabindex="0" role="button" data-cfg="route.rules[${t.index}]" data-note="${esc(t.why||(t.matched?T('совпало'):T('не совпало')))}" title="${esc(t.why||t.rule)}"><span class="gi">${t.index}</span><span class="gc">${ruleText(t.rule)}</span>${pill}</div>`;};
 const rows=foldMisses(trace,traceExpanded.has(c.id)).map(t=>t.skip?`<button class="grow skip noport" data-expand="${esc(c.id)}"><span class="gi">${t.skip[0].index}–${t.skip.at(-1).index}</span><span class="gc"><span class="k">${counted(t.skip.length,T('правило'),T('правила'),T('правил'))} ${T('не совпало · показать')}</span></span></button>`:row(t));
 if(!decided&&c.chain.length)rows.push(`<div class="grow final hit decision" tabindex="0" role="button" data-cfg="route.final" data-note="${T('ни одно правило не завершило маршрут')}"><span class="gi">∗</span><span class="gc"><span class="k">${T('final — правила не совпали')}</span></span><span class="pill">${esc(c.chain[0])}</span></div>`);
 if(!rows.length)rows.push(`<div class="grow noport"><span class="gi">—</span><span class="gc"><span class="k">${c.trace_truncated?T('трассировка сокращена'):T('правила не проверялись')}</span></span></div>`);
 const outs=new Map([...exits(cfg).map((o,i)=>[o.tag||String(i),['outbound',o]])]);
 const card=(cls,title,sub,ref='',note='')=>`<div class="gcard ${cls}" data-chain${ref?` tabindex="0" role="button" data-cfg="${esc(ref)}" data-note="${esc(note)}"`:''}><span class="gline"><b>${esc(title)}</b></span>${sub?`<span class="t">${esc(sub)}</span>`:''}</div>`;
 const by=decided?`route.rules[${decided.index}]`:'';
 let chain=c.chain.map((tag,k)=>{const [kind,o]=outs.get(tag)||[];if(!o)return tag==='reject'?card('action reject','reject','',by,T('действие правила')):card('leaf',tag,'',`outbound[${tag}]`);const next=c.chain[k+1];return card(GROUP_TYPES.includes(o.type)?'group':'leaf',tag,(GROUP_TYPES.includes(o.type)?rankName(o):o.type)+(o.server?` · ${o.server}${o.server_port?':'+o.server_port:''}`:''),`${kind}[${tag}]`,next?T('выбран: ')+next:'');});
 if(!chain.length&&decided?.action==='hijack-dns')chain=[card('dnss','DNS','hijack-dns → dns.rules',by,T('действие правила'))];
 if(!chain.length&&step?.missing)chain=[card('action reject','reject',T('FakeIP: запись не найдена'))];
 const inbound=(cfg.inbounds||[]).find((v,i)=>(v.tag||String(i))===c.inbound);
 return `<div class="tscroll"><div class="tgraph${step?' with-step':''}"><div class="tcol">${card('inbound',c.inbound||'—',inbound?.type||'',`inbound[${c.inbound}]`).replace(' data-chain',' data-in')}</div>${step?`<div class="tstep">${step.html}</div>`:''}<section class="gblock trules"><header><b>route.rules</b><span>${trace.length} ${T('проверено')}${c.trace_truncated?T(' · сокращено'):''}</span></header><div class="grows">${rows.join('')}</div></section><div class="tchain">${chain.join('')||T('<span class="note">Выбор маршрута…</span>')}</div><div class="gpop" hidden></div></div></div>`;
}
export function drawTraceGraph(root){
 const g=root?.querySelector('.tgraph');if(!g||!g.offsetWidth)return;
 g.querySelector('svg.gedges')?.remove();
 const base=g.getBoundingClientRect(),r=el=>{const b=el.getBoundingClientRect();return{l:b.left-base.left,r:b.right-base.left,cy:(b.top+b.bottom)/2-base.top};};
 const lines=[],link=(a,b,kind)=>{if(!a||!b)return;const s=r(a),t=r(b),x=(s.r+t.l)/2;lines.push({kind,pts:Math.abs(s.cy-t.cy)<1?[[s.r,s.cy],[t.l-2,t.cy]]:[[s.r,s.cy],[x,s.cy],[x,t.cy],[t.l-2,t.cy]]});};
 const chain=[...g.querySelectorAll('[data-chain]')],decision=g.querySelector('.grow.decision');
 const step=g.querySelector('[data-step]');
 link(g.querySelector('[data-in]'),step||g.querySelector('.grow'),'input');
 if(step&&step.classList.contains('invalid'))link(step,chain[0],'reject');else link(step,g.querySelector('.grow'),'dns');
 link(decision,chain[0],chain[0]?.classList.contains('reject')?'reject':chain[0]?.classList.contains('dnss')?'dns':decision?.classList.contains('final')?'final':'route');
 for(let i=1;i<chain.length;i++)link(chain[i-1],chain[i],'sel');
 const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg');svg.classList.add('gedges');svg.setAttribute('aria-hidden','true');svg.setAttribute('width',g.scrollWidth);svg.setAttribute('height',g.scrollHeight);
 const defs=document.createElementNS(ns,'defs');
 for(const k of ['route','final','reject','dns','input','sel']){const m=document.createElementNS(ns,'marker');for(const [a,v] of Object.entries({id:'tm-'+k,viewBox:'0 0 10 10',refX:'9',refY:'5',markerWidth:'9',markerHeight:'9',orient:'auto',markerUnits:'userSpaceOnUse'}))m.setAttribute(a,v);const p=document.createElementNS(ns,'path');p.setAttribute('d','M0 0L10 5L0 10z');p.classList.add('gtip','k-'+k);m.append(p);defs.append(m);}
 svg.append(defs);
 for(const L of lines){const p=document.createElementNS(ns,'path');p.setAttribute('d',pathD(L,[]));p.setAttribute('class','edge-line k-'+L.kind);p.setAttribute('marker-end',`url(#tm-${L.kind})`);svg.append(p);}
 g.prepend(svg);
}
