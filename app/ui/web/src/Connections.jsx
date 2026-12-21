import { For, Show, createEffect, createMemo, createSignal, onSettled } from 'solid-js';
import { T, LANG, counted } from './i18n.js';
import { snap, view, selectedConn, action, api, toast } from './store.js';
import { bytes, duration } from './util.js';
import { CONTINUING, traceDecision, traceGraphHtml, drawTraceGraph, traceClick, expandTrace, selectObject, openConfig, graphNodeExists } from './graph.js';
import { Page, PauseButton, DemoChip, tab } from './App.jsx';
import { eventFilter } from './Events.jsx';

const PAGE = 200;
// The tracker's states and reasons; an error is the server's own text.
const STATES = { routing: T('выбор маршрута'), dialing: T('соединение с выходом'), active: T('активно'), closed: T('завершено'), rejected: T('отклонено'), failed: T('не удалось соединиться'), error: T('ошибка') };
const REASONS = { default: T('правилом'), drop: T('правилом, без ответа'), reply: T('правилом, с ответом'), dashboard: T('закрыто из дашборда'), reload: T('закрыто при смене конфига'), 'no counters': T('без счётчиков HTTP-прокси') };
function stateText(c) {
  const reason = REASONS[c.reason] || c.reason;
  if (c.state === 'closed' && REASONS[c.reason]) return reason;
  return (STATES[c.state] || c.state) + (reason ? (c.state === 'rejected' && REASONS[c.reason] ? ' ' : ': ') + reason : '');
}
const routeText = c => c.chain.join(' → ') || (c.state === 'rejected' ? T('Отклонено') : c.state === 'failed' ? T('Нет соединения с выходом') : c.closed ? '—' : T('Выбор маршрута…'));
const failed = c => ['rejected', 'failed', 'error'].includes(c.state);

const index = new WeakMap();
function text(c) {
  let t = index.get(c);
  if (t === undefined) {
    const d = traceDecision(c);
    t = [c.id, '#' + c.id, c.destination, c.domain, c.source, c.original, c.fake, c.reverse, ...(c.resolved || []), c.inbound, c.network, c.protocol, stateText(c), ...c.chain, d ? `rule[${d.index}] ${d.rule} ${d.action}` : ''].filter(Boolean).join('\n').toLowerCase();
    index.set(c, t);
  }
  return t;
}
const KEYS = { destination: c => c.destination, route: c => c.chain.join(' → '), traffic: c => c.up + c.down, time: c => c.elapsed_ms };

export const [connFilter, setConnFilter] = createSignal('');
export const [connMode, setConnMode] = createSignal('all');

// What the filter menu hides: values of a group by `group:value`, and all but failures.
// DNS queries say little of where traffic goes, and there are many of them.
const FILTERS = 'dashboard-connection-filters';
const DEFAULTS = { off: ['protocol:dns'], failed: false };
const [filters, keepFilters] = createSignal((() => {
  try {
    const f = JSON.parse(localStorage.getItem(FILTERS));
    return { off: f.off.filter(k => typeof k === 'string'), failed: f.failed === true };
  } catch { return DEFAULTS; }
})());
function setFilters(f) {
  keepFilters(f);
  try { localStorage.setItem(FILTERS, JSON.stringify(f)); } catch {}
}
const GROUPS = [
  ['network', T('Сеть'), c => c.network || ''],
  ['protocol', T('Протокол'), c => c.protocol || ''],
  ['inbound', T('Вход'), c => c.inbound || ''],
  ['outbound', T('Выход'), c => c.chain[0] || ''],
];
const valueText = (group, v) => v ? (group === 'network' || group === 'protocol' ? v.toUpperCase() : v) : group === 'protocol' ? T('Не определён') : '—';
const hiddenBy = (f, c) => (f.failed && !failed(c)) || GROUPS.some(([k, , get]) => f.off.includes(k + ':' + get(c)));
const isDefault = f => !f.failed && f.off.join() === DEFAULTS.off.join();
const flip = key => { const f = filters(); setFilters({ ...f, off: f.off.includes(key) ? f.off.filter(k => k !== key) : [...f.off, key] }); };
const resetFilters = () => setFilters(DEFAULTS);
function chips() {
  const f = filters(), out = [];
  if (f.failed) out.push([T('Только с ошибкой'), () => setFilters({ ...f, failed: false })]);
  for (const key of f.off) {
    const group = GROUPS.find(([k]) => key.startsWith(k + ':'));
    if (group) out.push([T`${group[1]}: без ${valueText(group[0], key.slice(group[0].length + 1))}`, () => flip(key)]);
  }
  return out;
}

function FilterChips() {
  return (
    <Show when={chips().length}>
      <div class="fchips" id="filter-chips">
        <For each={chips()}>{([label, remove]) => <button type="button" class="fchip" aria-label={T`Убрать фильтр ${label}`} onClick={remove}><span>{label}</span><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18" /></svg></button>}</For>
        <Show when={!isDefault(filters())}><button type="button" class="link" id="filter-reset" onClick={resetFilters}>{T('Сбросить')}</button></Show>
      </div>
    </Show>
  );
}

function Filters(props) {
  const [open, setOpen] = createSignal(false);
  let wrap, button;
  const close = () => { setOpen(false); button.focus(); };
  createEffect(open, o => { if (o) wrap.querySelector('.fmenu input, .fmenu button')?.focus(); });
  // Counts are of what the state switch and the search leave, so a value is counted while hidden.
  const groups = createMemo(() => {
    const base = props.base();
    return GROUPS.map(([k, title, get]) => {
      const counts = new Map();
      for (const c of base) counts.set(get(c), (counts.get(get(c)) || 0) + 1);
      for (const key of filters().off) if (key.startsWith(k + ':')) { const v = key.slice(k.length + 1); counts.set(v, counts.get(v) || 0); }
      return { k, title, items: [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])) };
    });
  });
  return (
    <div class="fwrap" ref={el => wrap = el}
      onKeyDown={e => { if (e.key === 'Escape' && open()) { e.preventDefault(); close(); } }}
      onFocusOut={e => { if (open() && e.relatedTarget && !wrap.contains(e.relatedTarget)) setOpen(false); }}>
      <button type="button" id="connection-filters" ref={el => button = el} class="tbtn" aria-haspopup="dialog" aria-expanded={String(open())} aria-pressed={String(!!chips().length)} onClick={() => setOpen(!open())}>
        <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h16M7 12h10M10 18h4" /></svg>{T('Фильтры')}
        <Show when={chips().length}><span class="badge">{chips().length}</span></Show>
      </button>
      <Show when={open()}>
        <div class="fbackdrop" onClick={close} />
        <div class="card fmenu" id="filter-menu" role="dialog" aria-label={T('Фильтры соединений')}>
          <For each={groups()}>{g => (
            <fieldset data-group={g.k}>
              <legend>{g.title}</legend>
              <For each={g.items}>{([v, n]) => (
                <label class="chk"><input type="checkbox" data-value={v} checked={!filters().off.includes(g.k + ':' + v)} onChange={() => flip(g.k + ':' + v)} /><span class="ell">{valueText(g.k, v)}</span><span class="mono n">{n}</span></label>
              )}</For>
              <Show when={g.k === 'outbound'}>
                <label class="chk"><input type="checkbox" id="failed-only" checked={filters().failed} onChange={e => setFilters({ ...filters(), failed: e.currentTarget.checked })} /><span>{T('Только с ошибкой')}</span></label>
              </Show>
            </fieldset>
          )}</For>
          <div class="actions">
            <button type="button" onClick={resetFilters}>{T('Сбросить')}</button>
            <button type="button" class="primary" onClick={close}>{T('Готово')}</button>
          </div>
        </div>
      </Show>
    </div>
  );
}

// The details panel can be hidden from the toolbar; the table then takes its width.
const [details, setDetails] = createSignal(true);

function Detail(props) {
  const c = () => props.c;
  const decided = () => traceDecision(c());
  // Long runs of misses collapse: the trace is about what matched.
  const [all, setAll] = createSignal(false);
  const rows = createMemo(() => {
    const trace = c().trace || [], out = [];
    for (let i = 0; i < trace.length;) {
      let j = i;
      while (j < trace.length && !trace[j].matched) j++;
      if (j - i >= 4 && !all()) { out.push({ skip: trace.slice(i, j) }); i = j; }
      else for (; i < j; i++) out.push(trace[i]);
      if (i < trace.length) out.push(trace[i++]);
    }
    return out;
  });
  const findRule = () => {
    openConfig(false);
    const d = decided(), id = d ? 'route.rules[' + d.index + ']' : 'route.final';
    if (graphNodeExists(id)) selectObject(id);
  };
  const close = () => action(async () => { await api('close', { id: c().id }); toast(T('Соединение закрывается')); });
  // Closed, the panel hands the focus back to the row it was opened from.
  const dismiss = () => {
    const row = document.querySelector(`[data-detail="${CSS.escape(String(c().id))}"]`);
    selectedConn.set(null);
    row?.focus();
  };
  return (
    <div class="card drawer" id="connection-detail" onKeyDown={e => { if (e.key === 'Escape' && !e.target.closest('.gpop')) { e.preventDefault(); dismiss(); } }}>
      <header><h3 class="ell">{c().destination}</h3><span class="sp" /><button type="button" class="x" aria-label={T('Закрыть панель')} onClick={dismiss}>✕</button></header>
      <div class="pad">
        <dl>
          <dt>{T('Маршрут')}</dt><dd><b>{routeText(c())}</b></dd>
          <dt>{T('Вход')}</dt><dd>{c().inbound || '—'} <span class="tag">{c().network} · {c().protocol || '—'}</span></dd>
          <dt>{T('Источник')}</dt><dd class="mono">{c().source || '—'}</dd>
          <Show when={c().original && c().original !== c().destination}><dt>{T('Исходный адрес')}</dt><dd class="mono">{c().original}</dd></Show>
          <Show when={c().domain || c().resolved?.length}><dt>DNS / sniff</dt><dd>{[...(c().resolved || []), c().domain].filter(Boolean).join(', ')}</dd></Show>
          <dt>{T('Состояние')}</dt><dd class={{ bad: failed(c()) }}>{stateText(c())}</dd>
          <dt>{T('Начало')}</dt><dd>{c().started_ms ? new Date(c().started_ms).toLocaleTimeString(LANG) + ' · ' : ''}{duration(c().elapsed_ms)}</dd>
          <dt>ID</dt><dd class="mono">{c().id}</dd>
        </dl>
        <h4>{c().synthetic ? T('Правила · симуляция explain') : T('Правила')}<Show when={c().trace_truncated}> <span class="muted">· {T('сокращено')}</span></Show></h4>
        <ol class="trace">
          <For each={rows()}>{r => r.skip
            ? <li class="miss"><i>{r.skip[0].index}–{r.skip.at(-1).index}</i><span>{counted(r.skip.length, T('правило'), T('правила'), T('правил'))} {T('не совпало')} · <button type="button" class="link" onClick={() => { setAll(true); expandTrace(c().id); }}>{T('показать')}</button></span></li>
            : <li class={[r.matched ? 'hit' : 'miss', { decision: r === decided() }]} title={r.why}><i>{r.index}</i><span class="ell">{r.rule || T('Любое соединение')}</span><span class="pill">{r.matched ? (CONTINUING.route.includes(r.action) ? r.action + ' ↓' : r.action) : T('нет')}</span></li>
          }</For>
          <Show when={!decided() && c().chain.length}><li class="hit decision"><i>∗</i><span class="ell">{T('final — правила не совпали')}</span><span class="pill">{c().chain[0]}</span></li></Show>
        </ol>
        <div class="actions">
          <button type="button" id="find-rule" onClick={findRule}>{T('В конфиге')}</button>
          <span class="sp" />
          <Show when={!c().closed && !c().synthetic}><button type="button" data-close={c().id} class="danger" onClick={close}>{T('Закрыть соединение')}</button></Show>
          <Show when={failed(c())}><button type="button" class="link" data-events={c().id} onClick={() => eventFilter(c().id)}>{T('события')}</button></Show>
        </div>
      </div>
    </div>
  );
}

// Polling replaces the connection every 2 s; an unchanged trace keeps its DOM, popover included.
// A trace wider than the table is dragged sideways, as the config graph is.
function TraceGraph(props) {
  let root, x = 0, drag = null, moved = false;
  const [opened, setOpened] = createSignal(0);
  const html = createMemo(() => { opened(); return traceGraphHtml(props.c); });
  const place = () => {
    const box = root?.querySelector('.tscroll'), g = box?.querySelector('.tgraph');
    if (!g) return;
    x = Math.min(0, Math.max(x, box.clientWidth - g.scrollWidth));
    g.style.transform = `translateX(${x}px)`;
    box.classList.toggle('pannable', g.scrollWidth > box.clientWidth + 1);
  };
  createEffect(() => html(), () => { drawTraceGraph(root); place(); });
  onSettled(() => { const watch = new ResizeObserver(place); watch.observe(root); return () => watch.disconnect(); });
  const down = e => {
    if (e.button !== 0 || e.target.closest('[data-cfg],[data-expand],.gpop')) return;
    drag = { id: e.pointerId, start: e.clientX, x };
    moved = false;
  };
  const move = e => {
    if (!drag || e.pointerId !== drag.id) return;
    const dx = e.clientX - drag.start;
    if (!moved && Math.abs(dx) < 5) return;
    if (!moved) { moved = true; root.setPointerCapture(e.pointerId); }
    x = drag.x + dx;
    place();
  };
  const keys = e => {
    if (e.target.matches?.('[data-cfg],[data-expand]') && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); e.target.click(); return; }
    if (e.target !== root || !['ArrowLeft', 'ArrowRight'].includes(e.key)) return;
    e.preventDefault();
    x += e.key === 'ArrowLeft' ? 48 : -48;
    place();
  };
  const click = e => {
    if (moved) { moved = false; return; }
    const more = e.target.closest('[data-expand]');
    if (more) { expandTrace(more.dataset.expand); setOpened(opened() + 1); return; }
    traceClick(e);
  };
  return (
    <tr class="trace-row" id="connection-trace">
      <td colspan="4">
        <div class="tracebox" ref={el => root = el} tabindex="0" role="region" aria-label={T('Граф трассы. Стрелки влево и вправо сдвигают граф.')}
          innerHTML={html()} onPointerDown={down} onPointerMove={move} onPointerUp={() => { drag = null; }} onPointerCancel={() => { drag = null; }} onKeyDown={keys} onClick={click} />
      </td>
    </tr>
  );
}

export function Connections() {
  const [sort, setSort] = createSignal({ key: '', dir: 1 });
  const [limit, setLimit] = createSignal(PAGE);
  const base = createMemo(() => {
    if (view.get() !== 'connections') return [];
    const filter = connFilter().toLowerCase().trim(), mode = connMode();
    return snap.get().connections.filter(c => (mode === 'all' || (mode === 'closed') === c.closed) && (!filter || text(c).includes(filter)));
  });
  const rows = createMemo(() => {
    const f = filters();
    let r = base().filter(c => !hiddenBy(f, c));
    const { key, dir } = sort();
    if (key) r = r.map((c, i) => [KEYS[key](c), i, c]).sort((a, b) => (typeof a[0] === 'string' ? a[0].localeCompare(b[0]) : a[0] - b[0]) * dir || a[1] - b[1]).map(x => x[2]);
    return r;
  });
  const shown = createMemo(() => rows().slice(0, limit()));
  const selected = createMemo(() => selectedConn.get() && snap.get().connections.find(c => c.id === selectedConn.get()));
  createEffect(() => snap.get(), reveal);
  const by = key => () => setSort(s => ({ key, dir: s.key === key ? -s.dir : key === 'destination' || key === 'route' ? 1 : -1 }));
  const aria = key => sort().key === key ? (sort().dir > 0 ? 'ascending' : 'descending') : undefined;
  const Th = props => <th scope="col" class={props.class} aria-sort={aria(props.k)}><button type="button" class="sort" data-sort={props.k} onClick={by(props.k)}>{props.children}</button></th>;
  return (
    <Page name="connections" top={<><DemoChip /><span class="sp" /><PauseButton /></>}>
      <div class="bar">
        <label class="search"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5" /><path d="M16 16l4 4" /></svg>
          <input id="filter" type="search" aria-label={T('Поиск')} placeholder={T('Домен, IP, вход, выход, правило')} value={connFilter()} onInput={e => { setConnFilter(e.currentTarget.value); setLimit(PAGE); }} />
        </label>
        <div class="seg scroll" role="group" id="connection-state" aria-label={T('Состояние')}>
          <For each={[['all', T('Все')], ['live', T('Активные')], ['closed', T('Завершённые')]]}>{([k, name]) =>
            <button type="button" data-mode={k} class={{ on: connMode() === k }} aria-pressed={String(connMode() === k)} onClick={() => { setConnMode(k); setLimit(PAGE); }}>{name}</button>}</For>
        </div>
        <Filters base={base} />
        <span id="connection-count" class="muted">{shown().length < rows().length ? T`${shown().length} из ${rows().length}` : rows().length}<Show when={base().length > rows().length}> · {T`скрыто ${base().length - rows().length}`}</Show></span>
        <button type="button" id="toggle-detail" class="tbtn" aria-pressed={String(details())} title={T('Показать или скрыть панель деталей')} onClick={() => setDetails(!details())}>
          <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M15 4v16" /></svg>{T('Детали')}
        </button>
      </div>
      <FilterChips />
      <div class={['split', { open: !!selected() && details() }]}>
        <div class="card conn-scroll">
          <table class="conn-table" aria-label={T('Соединения')}>
            <thead><tr><Th k="destination">{T('Назначение')}</Th><Th k="route">{T('Маршрут')}</Th><Th k="traffic" class="r">{T('Трафик')}</Th><Th k="time" class="r">{T('Время')}</Th></tr></thead>
            <tbody id="connection-rows">
              <For each={shown()} keyed={c => c.id} fallback={<tr><td colspan="4" class="empty">{T('Соединений по этому фильтру нет.')}</td></tr>}>{c => (<>
                <tr data-detail={c().id} class={{ sel: selectedConn.get() === c().id, closed: c().closed }} tabindex="0" aria-current={selectedConn.get() === c().id ? 'true' : undefined}
                  onClick={() => selectedConn.set(c().id)} onKeyDown={e => { if (e.target !== e.currentTarget) return; if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selectedConn.set(c().id); } else if (e.key === 'Escape' && selectedConn.get() === c().id) { e.preventDefault(); selectedConn.set(null); } }}>
                  <td>{c().destination}<span class="sub mono">{c().network}·{c().protocol || '—'} · {c().source}</span></td>
                  <td><span class={{ bad: failed(c()) }}>{routeText(c())}</span><span class="sub">{c().inbound}</span></td>
                  <td class="r mono">{c().closed ? '—' : '↓ ' + bytes(c().down_rate || 0) + '/s'}<span class="sub">↑ {bytes(c().up)} · ↓ {bytes(c().down)}</span></td>
                  <td class="r" title={stateText(c())}>{duration(c().elapsed_ms)}<span class={['sub', { bad: failed(c()) }]}>{stateText(c())}</span></td>
                </tr>
                <Show when={selectedConn.get() === c().id}><TraceGraph c={c()} /></Show>
              </>)}</For>
            </tbody>
          </table>
          <Show when={shown().length < rows().length}><button type="button" id="connection-more" class="more" onClick={() => setLimit(limit() + PAGE)}>{T`Показать ещё ${Math.min(PAGE, rows().length - shown().length)}`}</button></Show>
        </div>
        <Show when={selectedConn.get() && details()}>
          <Show when={selected()} fallback={<div class="card drawer pad" id="connection-detail">{T('Соединение вытеснено из ограниченной истории.')}</div>}>{c => <Detail c={c()} />}</Show>
        </Show>
      </div>
    </Page>
  );
}

// The list may come only after the page opens, so the filters are checked once it has the
// connection.
let revealing = null;
function reveal() {
  if (revealing !== selectedConn.v) revealing = null;
  const c = revealing && snap.get()?.connections.find(c => c.id === revealing);
  if (!c) return;
  revealing = null;
  if (hiddenBy(filters(), c)) setFilters({ off: [], failed: false });
}
export function showConnection(id) {
  setConnFilter(''); setConnMode('all');
  selectedConn.set(id);
  revealing = id;
  reveal();
  tab('connections');
}
