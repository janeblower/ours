import { createMemo, createRoot, createSignal, flush } from "solid-js";
import { T } from "./i18n.js";
import { clock, download, inView } from "./util.js";
import { prefs, tab } from "./persist.js";
import * as nav from "./nav.js";
import { action, run } from "./ui/act.js";
import { ask, question } from "./ui/ask.js";

export { action, run, ask, question };

// A value imperative code reads at once (`.v`) and components read reactively (`get()`):
// a signal's own read lags its write until the next flush.
export function box(init) {
  const [get, set] = createSignal(init, { equals: false, ownedWrite: true });
  const b = {
    v: init,
    get,
    set(v) {
      b.v = v;
      set(() => v);
    },
  };
  return b;
}

export const snap = box(null);
export const draft = box("");
export const previewed = box(null);
export const previewView = box(null);
export const undoLog = box([]);
export const paused = box(false);
export const busy = box(false);
export const view = box(nav.first()?.view || "overview");
export const sourceMode = box(false);
export const live = box({ kind: "wait", text: T("Подключение…") });
export const notice = box(null);
export const toastBox = box(null);
export const auth = box(null);
export const stale = box(false);
export const selectedConn = box(null);
// Where the panel went after `admin.listen` was changed from this page: `{ listen, token, trial, since }`.
export const elsewhere = box(null);

// While paused, a page gets its list when it is first opened and keeps it after.
let seen = new Set();
const showView = view.set;
view.set = (v) => {
  const was = view.v;
  showView(v);
  if (v === was) return;
  if (notice.v && !notice.v.lost) notice.set(null);
  nav.moved(true);
  if (!snap.v || (paused.v && seen.has(v))) return;
  // What the page left was waiting for is not needed: the new one loads at once.
  loading?.abort(SWITCHED);
  refresh();
};

export const demo = () => !!snap.get()?.demo;
export const offline = () => live.get().kind === "off";
export const dirty = () => !!snap.get() && draft.get() !== snap.get().source;
/** The time on the server, whose clock may differ from this one. */
export const serverNow = () => snap.v.now_ms + Date.now() - live.v.at;
/** The running version is not written to the file, though it could be. */
export const unsaved = () => !!snap.get() && !snap.get().demo && snap.get().can_save && !snap.get().saved;

const THEMES = ["system", "light", "dark"],
  storedTheme = prefs.get("dashboard-theme");
export const theme = box(THEMES.includes(storedTheme) ? storedTheme : "system");
document.documentElement.dataset.theme = theme.v;
export function cycleTheme() {
  const next = THEMES[(THEMES.indexOf(theme.v) + 1) % THEMES.length];
  theme.set(next);
  document.documentElement.dataset.theme = next;
  prefs.set("dashboard-theme", next);
}

/** A message at the bottom; `action: { label, run }` puts a button in it. */
export function toast(text, options = {}) {
  const { bad = false, action } = options === true ? { bad: true } : options;
  toastBox.set({ text, bad, action });
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => toastBox.set(null), action ? 10000 : 5000);
}

// What signs the requests: the token of the run, or `users:` and the token of a session, which a
// name and a password of admin.users were changed for.
const CREDENTIALS = "admin-token";
let credentials = tab.get(CREDENTIALS) || "";
export const signedIn = () => !!credentials;
function remember(value) {
  credentials = value;
  if (value) tab.set(CREDENTIALS, value);
  else tab.del(CREDENTIALS);
}
const isUser = (c) => /^(users:|Basic )/.test(c);
// `X-Ours-Page` keeps the browser's own sign-in window away.
const headers = (c) => ({
  "X-Ours-Page": "1",
  ...(c && { Authorization: c.startsWith("Basic ") ? c : "Bearer " + c.replace(/^users:/, "") }),
});
const linkToken = (hash) => (hash.startsWith("#/") ? "" : new URLSearchParams(hash.slice(1)).get("token") || "");
/** A token from a link is kept only after the server took it. */
async function tryLink(token) {
  history.replaceState(null, "", location.pathname + location.search);
  let r;
  try {
    r = await fetch("/api/v1/status", { headers: headers(token), credentials: "omit" });
  } catch {
    r = {};
  }
  // No answer about the token itself: it is tried when the page asks next.
  if (r.status !== 401 && !r.ok) r = { ok: !credentials };
  if (r.ok) {
    remember(token);
    auth.set(null);
    refresh();
  } else if (!auth.v && (snap.v || credentials)) {
    toast(T("Токен из ссылки не подошёл, вы остались в панели"), true);
    if (!snap.v) refresh();
  } else {
    const { sign_in: kind = "token" } = await r.json().catch(() => ({}));
    auth.set({ kind, text: kind === "users" ? CHANGED_SIGN_IN : WRONG_TOKEN });
    live.set({ kind: "off", text: signInText() });
  }
}
const signInText = () => (auth.v?.kind === "users" ? T("Нужен вход") : T("Нужен токен"));
addEventListener("hashchange", () => {
  const token = linkToken(location.hash);
  if (token) tryLink(token);
});

/** Forgets who signed in, the draft and all that the tab kept: the page asks again. */
export function logout() {
  if (isUser(credentials)) api("session/close", {}).catch(() => {});
  remember("");
  spare = "";
  auth.set({ kind: snap.v?.admin?.mode || "token", text: "" });
  live.set({ kind: "off", text: signInText() });
  forgetDraft();
  tab.clear();
  dropPreview();
  snap.set(null);
  previewed.set(null);
  notice.set(null);
  draft.set("");
  undoLog.set([]);
  flush();
}
/** Signs in with a token, or with `Basic …` of a name and a password, which is changed for a session. */
export async function login(value) {
  if (!value.startsWith("Basic ")) remember(value.trim());
  else
    try {
      remember("users:" + (await api("session", {}, { as: value })).token);
    } catch (e) {
      if (e.message === "sign in with the token of this run") auth.set({ kind: "token", text: CHANGED_SIGN_IN });
      else lost(e);
      return;
    }
  await refresh(true);
}

const WRONG_TOKEN = T(
  "Токен не подошёл: у каждого запуска процесса свой токен. Откройте ссылку из его вывода или введите токен этого запуска.",
);
const CHANGED_SIGN_IN = T("Вход изменился: войдите по имени.");
const TIMEOUT = 14000,
  SWITCHED = "switched";
// Questions sent by POST: without an answer nothing was done.
const ASKS = /^(preview|route|dns|probe|locate|draft|edit|move|generate|clients\/export|adblock\/(check|rule))$/;
let expecting = null;
/** Asks the Admin API: GET, or POST when there is a body. `check(snapshot)` tells whether a change that got
 *  no answer in time was made after all; it is asked after the next poll. `as` signs this request alone. */
export async function api(path, body, { timeout = TIMEOUT, signal, check, as } = {}) {
  let response, value;
  const sent = as || credentials,
    limit = new AbortController(),
    timer = setTimeout(() => limit.abort("timeout"), timeout);
  const stop = () => limit.abort(signal.reason);
  signal?.addEventListener("abort", stop, { once: true });
  try {
    response = await fetch("/api/v1/" + path, {
      method: body ? "POST" : "GET",
      credentials: "omit",
      headers: { ...headers(sent), ...(body ? { "Content-Type": "application/json" } : {}) },
      body: body ? JSON.stringify({ revision: running(), ...body }) : undefined,
      signal: limit.signal,
    });
    value = await response.json();
  } catch (e) {
    if (signal?.aborted) throw Object.assign(Error(SWITCHED), { switched: true });
    if (e instanceof SyntaxError) throw Error(T("Некорректный ответ Admin API"));
    if (!limit.signal.aborted) throw Error(T("Процесс ours не отвечает: он остановлен, перезапускается или перегружен."));
    const s = Math.round(timeout / 1000);
    if (!body || as || ASKS.test(path)) throw Object.assign(Error(T`Ответ не успел прийти за ${s} с`), { slow: true });
    if (check) expecting = { check, after: performance.now() + 1500 };
    throw Object.assign(Error(T`Ответа нет ${s} с, действие могло выполниться`), { neutral: true });
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", stop);
  }
  // Another is signed in by now, or nobody: what was read is not for this page.
  if (!body && sent !== credentials) throw Object.assign(Error(SWITCHED), { switched: true });
  if (response.status === 401) {
    const kind = value.sign_in || "token";
    if (sent === credentials) {
      // The version before the one on trial takes this sign-in again.
      if (sent && performance.now() < trialEnds) spare ||= sent;
      // Whatever was sent is refused: forgotten at once, and nothing is asked until a new sign-in.
      remember("");
    }
    auth.set({
      kind,
      text: !sent
        ? ""
        : isUser(sent) !== (kind === "users")
          ? CHANGED_SIGN_IN
          : as
            ? T("Имя или пароль не подошли.")
            : isUser(sent)
              ? T("Вход закончился: войдите снова.")
              : WRONG_TOKEN,
    });
    throw Object.assign(Error(auth.v.text), { signin: true, shown: true });
  }
  if (response.status === 403 && /^the metrics role/.test(value.error)) {
    auth.set({ kind: "users", text: T("У этого пользователя только роль metrics: панель ему закрыта.") });
    throw Object.assign(Error(auth.v.text), { signin: true, shown: true });
  }
  // 503: the server is taken by another request.
  if (!response.ok) throw Object.assign(apiError(value.error || `HTTP ${response.status}`), { slow: response.status === 503 });
  if (auth.v && sent === credentials) auth.set(null);
  return value;
}

// While nobody answers this page — the panel moved, or its sign-in changed on trial — it looks
// whether the former address or sign-in works again.
let spare = "",
  trialEnds = 0;
async function knock() {
  if (spare && performance.now() > trialEnds + 15000) spare = "";
  if (!elsewhere.v && !(auth.v && spare)) return;
  // The former address still answers for a moment after the change.
  if (elsewhere.v && performance.now() - elsewhere.v.since < 3000) return;
  const c = spare || credentials;
  let r;
  try {
    r = await fetch("/api/v1/status", { headers: headers(c), credentials: "omit", signal: AbortSignal.timeout(4000) });
  } catch {
    return;
  }
  // A proxy in front answers for the process that is gone.
  if (r.status >= 500) return;
  if (r.ok) {
    remember(c);
    spare = "";
    auth.set(null);
  } else if (!elsewhere.v) return;
  elsewhere.set(null);
  refresh();
}

// The server's messages in the words of the page, with what to do. The server's own text stays
// under a disclosure. A configuration error keeps its position, which links to the line.
const RETRY = T("Конфиг успел измениться, страница уже показывает новый. Черновик цел: нажмите «Показать изменения» ещё раз.");
const API_ERRORS = [
  [/^conflict: running configuration changed.*/, RETRY],
  [
    /^conflict: the clients changed, and `(.*)` goes by its place among them$/,
    T("Список клиентов успел измениться, а у «$1» нет имени: под этим номером может быть уже другой. Проверьте список и повторите."),
  ],
  [
    /^conflict: file changed on disk.*/,
    T(
      "Файл config.yaml изменён на диске, поэтому не перезаписан. Скачайте активную версию или перечитайте файл: ваша правка останется в черновике.",
    ),
    () => [
      { label: T("Скачать"), run: () => download(snap.v.source, "config.yaml") },
      { label: T("Перечитать файл"), run: rereadFile },
    ],
  ],
  [
    /^write (\S+): permission denied.*/,
    T("Нет прав на запись в $1. Дайте процессу права на файл или скачайте конфиг и положите его сами."),
    () => [{ label: T("Скачать"), run: () => download(snap.v.source, "config.yaml") }],
  ],
  [
    /^(?:read|write) (\S+): No such file or directory.*/,
    T("Файла $1 нет на диске. Скачайте активную версию и положите её туда."),
    () => [{ label: T("Скачать"), run: () => download(snap.v.source, "config.yaml") }],
  ],
  [/^the configuration is empty$/, T("Конфиг пуст.")],
  [
    /^start \S+\[(.*)\]: \S+ (\S+): .*CAP_NET_BIND_SERVICE.*/,
    T("«$1» не открыл $2: для порта ниже 1024 процессу нужны права. Возьмите порт выше или запустите ours с CAP_NET_BIND_SERVICE."),
  ],
  [
    /^start \S+\[(.*)\]: listen (\S+) .*address already in use.*/,
    T("«$1» не открыл $2: адрес занят другим процессом или входом. Возьмите другой порт."),
  ],
  [/^config_file (\S+): not writable.*/, T("Файл $1 нельзя записать: клиентов этого входа нельзя менять из панели.")],
  [/^nowhere to save.*/, T("Сохранить некуда: конфиг собран из нескольких файлов или из stdin. Скачайте его.")],
  [/^destination without a port: (.*)/, T("В назначении нет порта: $1. Пример: example.org:443.")],
  [/^unknown group$/, T("Такой группы нет.")],
  [/^outbound not found in group: (.*)/, T("В группе нет выхода $1: её состав изменился.")],
  [/^connection already closed$/, T("Соединение уже закрыто.")],
  [/^no previous configuration$/, T("Предыдущей версии конфига нет.")],
  [/^a client named `(.*)` exists$/, T("Клиент «$1» уже есть. Дайте другое имя.")],
  [/^no client `(.*)`$/, T("Клиента «$1» уже нет: список обновлён.")],
  [/^name: expected a name$/, T("Введите имя.")],
  [/^name: at most 64 characters$/, T("Имя длиннее 64 знаков.")],
  [/^name: control characters are not allowed$/, T("В имени есть управляющие знаки.")],
  [/^name: `(.*)` is read as a variable$/, T("$1 в конфиге читается как переменная. Дайте другое имя.")],
  [/^several clients are named `(.*)`: edit the YAML$/, T("Клиентов с именем «$1» несколько: поправьте YAML.")],
  [/^host: expected a domain or an IP address$/, T("Нужен домен или IP-адрес сервера.")],
  [/^dns: `(.*)` is not an IP address$/, T("$1 — не IP-адрес.")],
  [/^inbound `(.*)` listens on port (\d+) .* as inbound `(.*)` does$/, T("Порт $2 уже занят входом «$3»: возьмите для «$1» другой.")],
  [/^host took (\S+), a private or CGNAT address.*/, T("Адрес $1 частный: снаружи клиенты по нему не подключатся. Укажите адрес сервера.")],
  [/^.*the host has no WAN address.*/, T("Сервер не знает своего внешнего адреса: впишите домен или IP.")],
  [
    /^(?:inbound|endpoint) `(.*)`: its (?:users|peers) are written inline.*/,
    T("Клиенты «$1» записаны в YAML одной строкой: перепишите их списком, по одному на строку."),
  ],
  [/^not saved: the running configuration has changes.*/, T("Не записано в файл: он уже отличался от работающей версии.")],
  [/^not saved: conflict: file changed on disk.*/, T("Не записано в файл: config.yaml изменён на диске. Правка действует до перезапуска.")],
  [/^not saved: write (\S+): permission denied.*/, T("Не записано: нет прав на запись в $1. Правка действует до перезапуска.")],
  [/^not saved: write (\S+): No such file or directory.*/, T("Не записано: файла $1 нет на диске. Правка действует до перезапуска.")],
  [/^not saved: (.*); the change lasts until the process restarts$/, T("Не записано в файл, правка действует до перезапуска: $1.")],
  [/^not a domain: (.*)/, T("Это не домен: $1.")],
  [/^too many admin connections.*/, T("Слишком много одновременных запросов к Admin API; повторите.")],
  [/^admin queue busy.*/, T("Admin API занят; повторите.")],
  [/^admin stopped$/, T("Admin API остановлен.")],
  [/^configuration exceeds 2 MiB$/, T("Конфиг больше 2 МиБ.")],
  [/^cross-origin request denied$/, T("Запрос с другого сайта отклонён.")],
  [/^invalid Host$/, T("Адрес страницы не принят: откройте панель по 127.0.0.1 или localhost.")],
];
const DOWNLOADS = [
  [
    /^.*the (?:\S+ )?subscription lists no server$/,
    T("В подписке нет ни одного сервера. Работает прежняя версия, загрузка повторится сама."),
  ],
  [/^.*lookup ([^\s:]+): .*NXDOMAIN.*/, T("Имени $1 не существует. Работает прежняя версия, загрузка повторится сама.")],
  [/^.*Connection refused.*/, T("Сервер не принимает соединения. Работает прежняя версия, загрузка повторится сама.")],
  [/^.*unexpected status: (\d+).*/, T("Сервер списка ответил ошибкой $1. Работает прежняя версия, загрузка повторится сама.")],
  [/^.*timed out.*/, T("Сервер не ответил. Работает прежняя версия, загрузка повторится сама.")],
  [/^.*TLS handshake: .*/, T("Не удалось установить защищённое соединение (TLS). Работает прежняя версия, загрузка повторится сама.")],
];
const DETAILS = [
  [/^listen: `(.*)` is not `host:port`$/, T("$1 — не «адрес:порт»; порт — число от 1 до 65535.")],
  [
    /`do: options` right before `to: block` changes nothing/,
    T("параметры соединения не действуют на отказ. Разделите правила: поставьте между ними «do: sniff»."),
  ],
  [
    /^the Admin API listens on a loopback address only.*/,
    T("панель слушает только локальный адрес. Оставьте 127.0.0.1 и заходите через ssh -L."),
  ],
  [/^not a PHC hash string.*/, T("нужен хеш argon2id: его печатает команда ours generate password-hash.")],
];
/** A server's message in the words of the page: `{ text, raw, actions }`; `raw` is set when it was translated. */
export function explain(message, errors = API_ERRORS) {
  for (const [pattern, text, actions] of errors)
    if (pattern.test(message)) return { text: message.replace(pattern, text), raw: message, actions: actions?.() };
  return { text: message };
}
/** Why a subscription was not downloaded. */
export const downloadError = (message) => explain(message, DOWNLOADS).text;
function apiError(message) {
  const at = /^(\d+):(\d+): ([^]*)$/.exec(message);
  if (at) {
    let detail = at[3],
      raw;
    for (const [pattern, text] of DETAILS) {
      const m = pattern.exec(detail);
      if (m) {
        raw = at[3];
        detail = text.replace(/\$(\d)/g, (_, i) => m[i]);
        break;
      }
    }
    return Object.assign(Error(T`Ошибка в конфиге, строка ${at[1]}, столбец ${at[2]}: ${detail}`), {
      line: +at[1],
      column: +at[2],
      detail,
      raw,
    });
  }
  const { text, raw, actions } = explain(message);
  return Object.assign(Error(text), { raw, actions, conflict: text === RETRY });
}

export function failure(error) {
  if (error.shown || error.switched) return;
  notice.set(error);
  flush();
  const box = document.getElementById("notice");
  if (!box || !inView(box)) toast(error.message, !error.neutral);
}

// What the cards read of the configuration the modules decoded: an inbound, outbound or rule-set
// is the members of its own block under its name and type, with the outbound it dials through.
export function decode(view) {
  const entities = (section) =>
    Object.entries(view?.[section] || {}).map(([tag, { type, dial, ...blocks }]) => ({
      ...blocks[type],
      tag,
      type,
      ...(dial?.detour ? { detour: dial.detour } : {}),
    }));
  const sections = view?.sections || {},
    rules = sections["route.rules"];
  return {
    inbounds: entities("inbounds"),
    outbounds: entities("outbounds"),
    endpoints: entities("endpoints"),
    dns: sections.dns,
    route: sections.route || rules ? { ...sections.route, rules: rules || [], rule_set: entities("rule_sets") } : undefined,
    admin: sections.admin,
    adblock: sections.adblock,
    subscriptions: sections.subscriptions,
  };
}
// What the graph and the editor show: the draft as its last preview read it, or else the
// configuration that runs, decoded once per revision.
export const previewModel = box(null);
let decoded = null;
function currentModel() {
  if (previewModel.v) return previewModel.v;
  const s = snap.v;
  if (!s) return null;
  if (decoded?.revision !== s.revision) decoded = { revision: s.revision, config: decode(s.view), graph: s.graph, objects: s.objects };
  return decoded;
}
const trackedModel = createRoot(() =>
  createMemo(() => {
    previewModel.get();
    snap.get();
    return currentModel();
  }),
);
export const model = {
  get v() {
    return currentModel();
  },
  get: trackedModel,
};
function showPreview(m) {
  previewModel.set(m);
  flush();
}

// The draft lives in the tab with the revision it was started from: a reload keeps it.
const DRAFT = "ours-draft";
let draftRevision = null,
  applied = null,
  saving;
// After an apply the page may not have read the new revision yet.
export const running = () => applied?.revision ?? snap.v?.revision;
function keepDraft() {
  clearTimeout(saving);
  if (!snap.v) return;
  if (draft.v === snap.v.source || snap.v.demo) {
    draftRevision = null;
    tab.del(DRAFT);
    return;
  }
  draftRevision ??= running();
  tab.set(DRAFT, JSON.stringify({ text: draft.v, revision: draftRevision }));
}
function forgetDraft() {
  clearTimeout(saving);
  draftRevision = null;
  tab.del(DRAFT);
}
addEventListener("pagehide", keepDraft);
const setText = draft.set;
draft.set = (text) => {
  setText(text);
  clearTimeout(saving);
  saving = setTimeout(keepDraft, 200);
};
function restoreDraft() {
  let kept = null;
  try {
    kept = JSON.parse(tab.get(DRAFT));
  } catch {}
  if (typeof kept?.text !== "string" || kept.text === snap.v.source) return tab.del(DRAFT);
  draftRevision = kept.revision;
  draft.set(kept.text);
  toast(
    kept.revision === snap.v.revision
      ? T("Черновик восстановлен")
      : T("Черновик восстановлен. Активная версия с тех пор изменилась: сравните их перед применением."),
    { action: { label: T("Сбросить"), run: resetDraft } },
  );
}
/** The revision the draft was started from, or null when there is no draft. */
export const draftBase = () => draftRevision;
/** The revisions a draft, or a step back to one, was started from. */
export const draftBases = () => [draftRevision, ...undoLog.v.map((step) => step.revision)];

// Programmatic edits replace the textarea value, which the browser's own undo does not cover.
export function setDraft(text) {
  const before = draft.v;
  if (text === before) return;
  undoLog.set([...undoLog.v, { before, after: text, revision: draftRevision ?? running() }].slice(-20));
  draft.set(text);
  previewed.set(null);
}
export function editDraft(text) {
  draft.set(text);
  previewed.set(null);
}
export async function undoDraft() {
  const last = undoLog.v.at(-1);
  if (!last) return;
  if (
    draft.v !== last.after &&
    !(await ask({
      title: T("Отменить правку?"),
      text: T("После последней правки черновик меняли вручную. Отмена вернёт текст до правки, ручные изменения пропадут."),
      ok: T("Отменить правку"),
      danger: true,
    }))
  )
    return;
  undoLog.set(undoLog.v.slice(0, -1));
  editDraft(last.before);
  draftRevision = last.before === snap.v.source ? null : last.revision;
  await run(null, syncDraft);
}
export async function resetDraft() {
  setDraft(snap.v.source);
  draftRevision = null;
  // Said after the steps that clear older messages.
  await run(null, syncDraft);
  toast(T("Черновик сброшен к активной версии"), { action: { label: T("Отменить"), run: undoDraft } });
}
export async function syncDraft() {
  if (draft.v !== snap.v.source) return preview();
  dropPreview();
}

// An answer to a check that another one or a reset has overtaken is not shown.
let checks = 0;
function dropPreview() {
  checks++;
  previewView.set(null);
  showPreview(null);
}
export async function preview() {
  const source = draft.v,
    revision = running(),
    turn = ++checks;
  previewView.set({ pending: true });
  previewed.set(null);
  let result;
  try {
    result = await api("preview", { source });
  } catch (e) {
    if (turn !== checks) return;
    previewView.set({ error: e });
    e.shown ||= view.v === "config";
    throw e;
  }
  if (turn !== checks) return;
  showPreview({ config: decode(result.config), graph: result.graph, objects: result.objects });
  previewed.set({ source, revision });
  previewView.set({ result });
}
export const canApply = () => !demo() && previewed.get()?.source === draft.get() && !!snap.get() && previewed.get()?.revision === running();
/** Applies the checked draft. What was typed meanwhile stays a draft: the text sent becomes the running one.
 *  `confirm` — for how many seconds it is on trial. */
export async function apply(options = {}) {
  const p = previewed.v;
  if (p?.source !== draft.v || p?.revision !== running()) throw Error(T("Сначала проверьте текущую версию черновика"));
  const admin = previewView.v?.result?.admin;
  if (options.confirm) {
    spare = "";
    trialEnds = performance.now() + options.confirm * 1000 + TIMEOUT;
  }
  const result = await api("apply", { source: p.source, ...options }, { check: (s) => s.source === p.source });
  applied = result;
  // A step back over one's own change takes nothing of another's.
  undoLog.set(undoLog.v.map((step) => (step.revision === p.revision ? { ...step, revision: result.revision } : step)));
  snap.v.source = p.source;
  snap.v.saved = false;
  snap.v.confirm = result.confirm;
  snap.set(snap.v);
  draftRevision = null;
  keepDraft();
  previewed.set(null);
  if (admin?.to.listen && admin.from.listen !== admin.to.listen) {
    // The token of the run is the same at the new address; a session is not carried there.
    elsewhere.set({
      listen: admin.to.listen,
      token: admin.to.users.length || isUser(credentials) ? "" : credentials,
      trial: !!options.confirm,
      since: performance.now(),
    });
    live.set({ kind: "off", text: T("Панель на новом адресе") });
  }
  return result;
}
/** Writes the running version to the file. */
export const saveToFile = () =>
  action(async () => {
    const r = await api("save", {}, { check: (s) => s.saved });
    toast(r.backup ? T`Сохранено, прежний файл — ${r.backup}` : T("Сохранено"));
  });
/** The button «Сохранить в файл» for a message about an applied change. */
export const saveAction = () => (snap.v?.can_save ? { label: T("Сохранить в файл"), run: saveToFile } : undefined);
export const rereadFile = () =>
  action(async () => {
    // What ran and was not in the file stays as the draft.
    const own = !snap.v.saved;
    held = own && running();
    try {
      await api("reload", {});
    } catch (e) {
      if (!e.neutral) held = false;
      throw e;
    }
    toast(own ? T("Работает версия из файла; ваша правка — в черновике") : T("Работает версия из файла"));
  });
// The revision whose text the draft takes when the file has replaced it.
let held = false;

// The status every time, which carries what every page shows; a list only for the page that
// shows it, the last one kept for the others; the configuration only when its revision moved.
const LISTS = { overview: ["subscriptions"], connections: ["connections"], events: ["events"] };
let loading = null;
async function fetchSnapshot(signal) {
  const lists = LISTS[view.v] || [],
    name = view.v;
  const [status, ...got] = await Promise.all(["status", ...lists].map((r) => api(r, undefined, { signal })));
  const s = snap.v;
  if (!s) live.set({ kind: "wait", text: T("Загружается конфиг…") });
  const config =
    s && s.revision === status.revision
      ? { revision: s.revision, source: s.source, config: s.view, objects: s.objects, graph: s.graph }
      : await api("config", undefined, { timeout: 60000 });
  // Another version came between the two answers: they say different things.
  if (config.revision !== status.revision) return fetchSnapshot(signal);
  seen.add(name);
  const parts = { connections: s?.connections || [], events: s?.events || [], subscriptions: s?.subscriptions || [] };
  lists.forEach((name, i) => {
    parts[name] = name === "connections" ? got[i].connections : got[i];
  });
  // `loaded` — the lists that came at least once: an empty one means there is nothing.
  return {
    ...status,
    ...status.summary,
    ...parts,
    ...config,
    view: config.config,
    loaded: { ...s?.loaded, ...Object.fromEntries(lists.map((l) => [l, true])) },
  };
}

let refreshing = null,
  again = false;
export const isRefreshing = () => !!refreshing;
// The last counters seen of each connection, peer and the totals, and when: a rate is over the
// time since that sample, however long a page did not ask for it; the first sample gives none (null).
const prior = new Map();
function rate(key, up, down, now) {
  const old = prior.get(key);
  // A page read again right after an action says nothing new of the rate.
  if (old && now - old.t < 1500) return old.rate;
  const dt = old && (now - old.t) / 1000,
    rate = old ? [Math.max(0, up - old.up) / dt, Math.max(0, down - old.down) / dt] : [null, null];
  prior.set(key, { up, down, t: now, rate });
  return rate;
}
const processOf = (revision) => String(revision).split("-")[1];
/** Reads the state again; `wait` — also after one that is on its way. */
export async function refresh(wait = false) {
  if (busy.v || elsewhere.v) return;
  if (refreshing) {
    again = true;
    if (wait) await refreshing;
    return;
  }
  refreshing = read();
  await refreshing;
}
async function read() {
  loading = new AbortController();
  try {
    const next = await fetchSnapshot(loading.signal);
    const s = snap.v,
      wasDirty = s && draft.v !== s.source,
      moved = s && s.revision !== next.revision,
      reread = held && next.revision !== held;
    if (notice.v?.lost) notice.set(null);
    let keep = wasDirty && draft.v !== next.source;
    if (moved) {
      previewed.set(null);
      const restarted = processOf(s.revision) !== processOf(next.revision);
      if (!wasDirty && s.source !== next.source && (reread || (restarted && !s.saved && s.can_save))) {
        // Read again from the file, the draft is from before it: what the file changed is shown as someone else's.
        keep = true;
        draftRevision = restarted ? next.revision : s.revision;
        if (restarted) notice.set({ message: T("Процесс загрузил файл; ваша несохранённая версия — в черновике."), kind: "warn" });
      } else if (wasDirty && s.source !== next.source && draft.v !== next.source && !notice.v?.conflict)
        notice.set({
          message: restarted
            ? T("Процесс перезапущен и загрузил файл. Черновик цел; сравните его с новой версией перед применением.")
            : T("Активный конфиг изменился. Черновик сохранён; сравните его с новой версией перед применением."),
          kind: "warn",
        });
    }
    if (reread) held = false;
    if (!s || moved) applied = null;
    const now = performance.now();
    [next.up_rate, next.down_rate] = rate("total", next.up, next.down, now);
    const keys = new Set(["total"]);
    if (next.connections !== s?.connections)
      for (const c of next.connections) {
        keys.add(c.id);
        [c.up_rate, c.down_rate] = c.closed ? [0, 0] : rate(c.id, c.up, c.down, now);
      }
    else for (const c of next.connections) keys.add(c.id);
    for (const o of next.outbounds)
      for (const p of o.status.peers || []) {
        const key = `peer:${o.tag}/${p.public_key}`;
        keys.add(key);
        [p.tx_rate, p.rx_rate] = rate(key, p.tx, p.rx, now);
      }
    for (const key of prior.keys()) if (!keys.has(key)) prior.delete(key);
    next.config = decode(next.config);
    snap.set(next);
    stale.set(false);
    live.set({ kind: "on", at: Date.now() });
    if (!s) {
      draft.set(next.source);
      showPreview(null);
      restoreDraft();
      flush();
      nav.arrive();
    } else if (!keep && moved) {
      draft.set(next.source);
      dropPreview();
    }
    if (expecting && now > expecting.after) {
      const done = expecting.check(next);
      expecting = null;
      if (notice.v?.neutral) notice.set(null);
      toast(done ? T("Применено") : T("Не применено: ответа не было, на сервере всё по-прежнему"), {
        bad: !done,
        action: done && !next.saved ? saveAction() : undefined,
      });
    }
  } catch (e) {
    if (!e.switched) lost(e);
  } finally {
    refreshing = null;
    loading = null;
    if (again) {
      again = false;
      if (!auth.v || credentials) await refresh();
    }
  }
}

// Whatever is on screen is from the last good answer; say so instead of keeping a green status.
function lost(e) {
  if (e.signin) {
    live.set({ kind: "off", text: signInText() });
    if (notice.v?.lost) notice.set(null);
    return;
  }
  const at = live.v.at;
  live.set({ kind: "off", text: e.slow ? T("Ответ задерживается") : T("Нет соединения"), at });
  notice.set({ message: at ? e.message.replace(/\.?$/, ".") + T` Данные на странице — на ${clock(at)}.` : e.message, lost: true });
  stale.set(!!snap.v);
}

export function start() {
  const token = linkToken(location.hash);
  nav.connect(
    () => view.v,
    (v) => view.set(v),
  );
  if (token) tryLink(token);
  else refresh();
  // While the sign-in form is up, every tick would only be refused again.
  setInterval(() => {
    if (!paused.v && !document.hidden && !auth.v) refresh();
  }, 2000);
  // Paused, the page still learns whether the process is there; its data stays.
  setInterval(async () => {
    if (!paused.v || document.hidden || auth.v || refreshing || elsewhere.v) return;
    try {
      await api("status");
      if (live.v.kind === "off") {
        live.set({ kind: "on", at: live.v.at });
        stale.set(false);
        if (notice.v?.lost) notice.set(null);
      }
    } catch (e) {
      if (!e.switched) lost(e);
    }
  }, 10000);
  setInterval(knock, 5000);
}
export function togglePause() {
  paused.set(!paused.v);
  seen = new Set([view.v]);
  if (!paused.v) refresh();
}
