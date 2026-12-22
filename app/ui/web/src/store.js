import { createMemo, createRoot, createSignal, flush } from 'solid-js';
import { T, LANG } from './i18n.js';
import { inView } from './util.js';

// A value imperative code reads at once (`.v`) and components read reactively (`get()`):
// a signal's own read lags its write until the next flush.
export function box(init) {
  const [get, set] = createSignal(init, { equals: false, ownedWrite: true });
  const b = { v: init, get, set(v) { b.v = v; set(() => v); } };
  return b;
}

export const snap = box(null);
export const draft = box('');
export const previewed = box(null);
export const previewView = box(null);
export const undoLog = box([]);
export const paused = box(false);
export const busy = box(false);
export const view = box('overview');
// A page that opens gets its list now, paused or not: pausing stops the ticks only.
const showView = view.set;
view.set = v => { const was = view.v; showView(v); if (v !== was && snap.v) refresh(); };
export const sourceMode = box(false);
export const live = box({ kind: 'wait', text: T('Подключение…') });
export const notice = box(null);
export const toastBox = box(null);
export const auth = box(null);
export const stale = box(false);
export const selectedConn = box(null);

export const demo = () => !!snap.get()?.demo;
export const offline = () => live.get().kind === 'off';
export const dirty = () => !!snap.get() && draft.get() !== snap.get().source;

const THEMES = ['system', 'light', 'dark'];
export const theme = box((() => { try { const t = localStorage.getItem('dashboard-theme'); return THEMES.includes(t) ? t : 'system'; } catch { return 'system'; } })());
document.documentElement.dataset.theme = theme.v;
export function cycleTheme() {
  const next = THEMES[(THEMES.indexOf(theme.v) + 1) % THEMES.length];
  theme.set(next);
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem('dashboard-theme', next); } catch {}
}

export function toast(text, bad = false) {
  toastBox.set({ text, bad });
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => toastBox.set(null), 5000);
}

// A remembered token is tried only after a request without it was refused: with admin.users the
// browser signs the requests in itself, and a token would take the place of its credentials.
let token = new URLSearchParams(location.hash.slice(1)).get('token') || '';
if (location.hash) history.replaceState(null, '', location.pathname);
if (token) sessionStorage.setItem('admin-token', token);
addEventListener('hashchange', () => {
  const incoming = new URLSearchParams(location.hash.slice(1)).get('token');
  if (!incoming) return;
  token = incoming;
  sessionStorage.setItem('admin-token', token);
  history.replaceState(null, '', location.pathname);
  refresh();
});
export const getToken = () => token;
export const setToken = value => { token = value; };
// Forgets the token of this tab: the page asks for one again. Basic credentials stay with the
// browser until it closes; there is no way for a page to drop them.
export function logout() {
  token = '';
  sessionStorage.removeItem('admin-token');
  auth.set(T('Введите токен этого запуска.'));
  live.set({ kind: 'off', text: T('Нужен токен') });
  snap.set(null);
  flush();
}
export function login(value) {
  token = value.trim();
  sessionStorage.setItem('admin-token', token);
  refresh();
}

export async function api(path, body, retried = false) {
  let response;
  const sent = token;
  try {
    response = await fetch('/api/v1/' + path, {
      method: body ? 'POST' : 'GET', credentials: 'same-origin',
      headers: { ...(sent ? { Authorization: 'Bearer ' + sent } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify({ revision: snap.v?.revision, ...body }) : undefined,
      signal: AbortSignal.timeout(14000),
    });
  } catch { throw Error(T('Процесс ours не отвечает: он остановлен, перезапускается или перегружен.')); }
  let value;
  try { value = await response.json(); } catch { throw Error(T('Некорректный ответ Admin API')); }
  if (response.status === 401 && /^Basic/i.test(response.headers.get('WWW-Authenticate') || '')) {
    if (sent && !retried) { token = ''; sessionStorage.removeItem('admin-token'); return api(path, body, true); }
    throw Error(T('Имя или пароль не подошли: обновите страницу и войдите заново как пользователь из admin.users.'));
  }
  if (response.status === 401 && !sent && !retried && (token || sessionStorage.getItem('admin-token'))) {
    token ||= sessionStorage.getItem('admin-token');
    return api(path, body, true);
  }
  if (response.status === 401) {
    const text = sent ? T('Токен не подошёл: у каждого запуска процесса свой токен. Откройте ссылку из его вывода или введите токен этого запуска.') : T('Введите токен этого запуска.');
    auth.set(text);
    throw Object.assign(Error(text), { signin: !sent });
  }
  if (!response.ok) throw apiError(value.error || `HTTP ${response.status}`);
  auth.set(null);
  return value;
}

// The server's messages and codes, in the words of the page. A configuration error keeps its
// position, which links to the line in the editor.
const API_ERRORS = [
  [/^conflict: running configuration changed.*/, T('Активный конфиг изменился: обновите страницу перед применением.')],
  [/^destination without a port: (.*)/, T('В назначении нет порта: $1. Пример: example.org:443.')],
  [/^unknown group$/, T('Такой группы нет.')],
  [/^connection already closed$/, T('Соединение уже закрыто.')],
  [/^no previous configuration$/, T('Предыдущей версии конфига нет.')],
  [/^too many admin connections.*/, T('Слишком много одновременных запросов к Admin API; повторите.')],
  [/^admin queue busy.*/, T('Admin API занят; повторите.')],
  [/^admin stopped$/, T('Admin API остановлен.')],
  [/^configuration exceeds 2 MiB$/, T('Конфиг больше 2 МиБ.')],
  [/^cross-origin request denied$/, T('Запрос с другого сайта отклонён.')],
  [/^invalid Host$/, T('Адрес страницы не принят: откройте дашборд по 127.0.0.1 или localhost.')],
];
function apiError(message) {
  const at = /^(\d+):(\d+): ([^]*)$/.exec(message);
  if (at) return Object.assign(Error(T`Ошибка в конфиге, строка ${at[1]}, столбец ${at[2]}: ${at[3]}`), { line: +at[1], column: +at[2], detail: at[3] });
  for (const [pattern, text] of API_ERRORS) if (pattern.test(message)) return Error(message.replace(pattern, text));
  return Error(/[а-яё]/i.test(message) ? message : 'Admin API: ' + message);
}

export function failure(error) {
  if (error.shown) return;
  notice.set(error);
  flush();
  const box = document.getElementById('notice');
  if (!box || !inView(box)) toast(error.message, true);
}

export async function action(fn) {
  if (busy.v) return;
  busy.set(true);
  try { notice.set(null); toastBox.set(null); await fn(); }
  catch (e) { failure(e); }
  finally { busy.set(false); refresh(); }
}

// What the cards read of the configuration the modules decoded: an inbound, outbound or rule-set
// is the members of its own block under its name and type, with the outbound it dials through.
export function decode(view) {
  const entities = section => Object.entries(view?.[section] || {}).map(([tag, { type, dial, ...blocks }]) => ({ ...blocks[type], tag, type, ...(dial?.detour ? { detour: dial.detour } : {}) }));
  const sections = view?.sections || {}, rules = sections['route.rules'];
  return {
    inbounds: entities('inbounds'), outbounds: entities('outbounds'), endpoints: entities('endpoints'), dns: sections.dns,
    route: sections.route || rules ? { ...sections.route, rules: rules || [], rule_set: entities('rule_sets') } : undefined,
  };
}
// What the graph and the editor show: the draft as its last preview read it, or else the
// configuration that runs, decoded once per revision.
export const previewModel = box(null);
let running = null;
function currentModel() {
  if (previewModel.v) return previewModel.v;
  const s = snap.v;
  if (!s) return null;
  if (running?.revision !== s.revision) running = { revision: s.revision, config: decode(s.view), graph: s.graph, objects: s.objects };
  return running;
}
const trackedModel = createRoot(() => createMemo(() => { previewModel.get(); snap.get(); return currentModel(); }));
export const model = { get v() { return currentModel(); }, get: trackedModel };
function showPreview(m) {
  previewModel.set(m);
  flush();
}

// Programmatic edits replace the textarea value, which the browser's own undo does not cover.
export function setDraft(text) {
  const before = draft.v;
  if (text === before) return;
  undoLog.set([...undoLog.v, { before, after: text }].slice(-20));
  draft.set(text);
  previewed.set(null);
}
export function editDraft(text) { draft.set(text); previewed.set(null); }
export function undoDraft() {
  const last = undoLog.v.at(-1);
  if (!last) return;
  if (draft.v !== last.after && !confirm(T('После последней правки черновик меняли вручную. Отмена вернёт текст до правки, ручные изменения пропадут. Продолжить?'))) return;
  undoLog.set(undoLog.v.slice(0, -1));
  editDraft(last.before);
  action(syncDraft);
}
export function resetDraft() {
  setDraft(snap.v.source);
  toast(T('Черновик сброшен к активной версии; «Отменить правку» вернёт его'));
  action(syncDraft);
}
export async function syncDraft() {
  if (draft.v !== snap.v.source) return preview();
  previewView.set(null);
  showPreview(null);
}

export async function preview() {
  const source = draft.v, revision = snap.v.revision;
  previewView.set({ pending: true });
  previewed.set(null);
  let result;
  try { result = await api('preview', { source }); }
  catch (e) { previewView.set({ error: e }); e.shown = true; throw e; }
  showPreview({ config: decode(result.config), graph: result.graph, objects: result.objects });
  previewed.set({ source, revision });
  previewView.set({ result });
}
export const canApply = () => !demo() && previewed.get()?.source === draft.get() && previewed.get()?.revision === snap.get()?.revision;
export async function apply() {
  const p = previewed.v;
  if (p?.source !== draft.v || p?.revision !== snap.v.revision) throw Error(T('Сначала проверьте текущую версию черновика'));
  const result = await api('apply', { source: p.source });
  snap.v.source = draft.v;
  snap.set(snap.v);
  previewed.set(null);
  return result;
}

// Set once the page asked about the draft itself, so the browser does not ask again.
let leaving = false;
export const leave = () => { leaving = true; };
addEventListener('beforeunload', e => { if (!leaving && snap.v && draft.v !== snap.v.source && !snap.v.demo) { e.preventDefault(); e.returnValue = ''; } });

// The status every time, which carries what every page shows; a list only for the page that
// shows it, the last one kept for the others; the configuration only when its revision moved.
const LISTS = { overview: ['subscriptions'], connections: ['connections'], events: ['events'] };
async function fetchSnapshot() {
  const lists = LISTS[view.v] || [];
  const [status, ...got] = await Promise.all(['status', ...lists].map(r => api(r)));
  const s = snap.v;
  const config = s && s.revision === status.revision ? { revision: s.revision, source: s.source, config: s.view, objects: s.objects, graph: s.graph } : await api('config');
  const parts = { connections: s?.connections || [], events: s?.events || [], subscriptions: s?.subscriptions || [] };
  lists.forEach((name, i) => { parts[name] = name === 'connections' ? got[i].connections : got[i]; });
  return { ...status, ...status.summary, ...parts, ...config, view: config.config };
}

let refreshing = false, again = false;
export const isRefreshing = () => refreshing;
// The last counters seen of each connection, peer and the totals, and when: a rate is over the
// time since that sample, however long a page did not ask for it.
const prior = new Map();
function rate(key, up, down, now) {
  const old = prior.get(key);
  prior.set(key, { up, down, t: now });
  if (!old || now <= old.t) return [0, 0];
  const dt = (now - old.t) / 1000;
  return [Math.max(0, up - old.up) / dt, Math.max(0, down - old.down) / dt];
}
export async function refresh() {
  if (busy.v) return;
  if (refreshing) { again = true; return; }
  refreshing = true;
  try {
    const wasOffline = live.v.kind === 'off';
    const next = await fetchSnapshot();
    if (wasOffline) notice.set(null);
    const s = snap.v, wasDirty = s && draft.v !== s.source;
    if (s && s.revision !== next.revision) {
      previewed.set(null);
      if (wasDirty) notice.set(T('Активный конфиг изменился. Черновик сохранён; сравните его с новой версией перед применением.'));
    }
    const now = performance.now();
    [next.up_rate, next.down_rate] = rate('total', next.up, next.down, now);
    const keys = new Set(['total']);
    if (next.connections !== s?.connections) for (const c of next.connections) {
      keys.add(c.id);
      [c.up_rate, c.down_rate] = c.closed ? [0, 0] : rate(c.id, c.up, c.down, now);
    } else for (const c of next.connections) keys.add(c.id);
    for (const o of next.outbounds) for (const p of o.status.peers || []) {
      const key = `peer:${o.tag}/${p.public_key}`;
      keys.add(key);
      [p.tx_rate, p.rx_rate] = rate(key, p.tx, p.rx, now);
    }
    for (const key of prior.keys()) if (!keys.has(key)) prior.delete(key);
    next.config = decode(next.config);
    snap.set(next);
    stale.set(false);
    live.set({ kind: 'on', at: new Date() });
    if (!s || (!wasDirty && next.revision !== s.revision)) {
      draft.set(next.source);
      showPreview(null);
    }
  } catch (e) { lost(e); } finally {
    refreshing = false;
    if (again) { again = false; refresh(); }
  }
}

// Whatever is on screen is from the last good answer; say so instead of keeping a green status.
function lost(e) {
  if (e.signin) { live.set({ kind: 'off', text: T('Нужен токен') }); notice.set(null); return; }
  const since = live.v.at ? live.v.at.toLocaleTimeString(LANG) : '';
  live.set({ kind: 'off', text: T('Нет соединения'), at: live.v.at });
  notice.set(e.message + (since ? T` Данные на странице — на ${since}.` : ''));
  stale.set(!!snap.v);
}

export function start() {
  refresh();
  // While the sign-in form is up, every tick would only be refused again.
  setInterval(() => { if (!paused.v && !document.hidden && !auth.v) refresh(); }, 2000);
}
export function togglePause() {
  paused.set(!paused.v);
  if (!paused.v) refresh();
}
