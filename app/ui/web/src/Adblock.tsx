import { For, Show, createEffect, createMemo, createSignal, flush, onSettled, untrack } from "solid-js";
import { T, counted, plural } from "./i18n.ts";
import {
  running,
  snap,
  draft,
  view,
  paused,
  busy,
  action,
  api,
  failure,
  toast,
  setDraft,
  preview,
  apply,
  ask,
  run,
  saveAction,
  saveToFile,
  unsaved,
  offline,
} from "./store.ts";
import * as nav from "./nav.ts";
import {
  ago,
  bytes,
  clock,
  dateTime,
  day,
  duration,
  ms as millis,
  num,
  visible,
  flag,
  holds,
  list,
  problemOf,
  sure,
  placeOf,
} from "./util.ts";
import { Act, Empty, Fresh, Hint, Modal, locked } from "./ui/kit.tsx";
import { openYamlAt } from "./Config.tsx";
import { goConnections } from "./Connections.tsx";
import { Page } from "./App.tsx";
import type { JSX } from "@solidjs/web";
import type {
  AdblockLog,
  AdblockSection,
  AdblockStats,
  AdblockStatus,
  AdblockSummary,
  AdblockVerdict,
  DraftStep,
  FilterList,
  ListWarning,
  LogEntry,
  Path,
  PreviewAnswer,
} from "./types.ts";
import type { Timer } from "./store.ts";

const ms = (micros: number) => (micros < 1000 ? T("<1 мс") : millis(micros / 1000));
// There is nothing to filter without DNS, so an example for a configuration that has none brings it too.
const DNS_EXAMPLE = `listen: 10.0.0.1:53\nupstreams:\n  isp:\n    udp: 192.0.2.53\nfinal:\n  upstream: isp`;
const EXAMPLE = `lists:\n  base:\n    url: https://lists.example.org/base.txt\n    update: 24h\nrules: []`;
const quote = (text: string) => "'" + String(text).replaceAll("'", "''") + "'";
const listName = (name: string | null | undefined) => (name === "rules" ? T("Свои правила") : (name ?? ""));
const every = (s: number) =>
  s === 86_400
    ? T("раз в сутки")
    : s === 3600
      ? T("раз в час")
      : s % 86_400 === 0
        ? T`каждые ${s / 86_400} дн`
        : s % 3600 === 0
          ? T`каждые ${s / 3600} ч`
          : T`каждые ${Math.round(s / 60)} мин`;
const keeps = (s: number) => (s % 86_400 ? T`${num(Math.round(s / 3600))} ч` : counted(s / 86_400, T("день"), T("дня"), T("дней")));
const shortDay = (t: number) => day(t).replace(/\.?,? \d{4}.*$/, "");
const minute = (t: number) => shortDay(t) + ", " + clock(t).slice(0, 5);
const PERIODS: Array<[seconds: number, name: string]> = [
  [86_400, T("24 ч")],
  [604_800, T("7 дн")],
  [2_592_000, T("30 дн")],
];
type Tab = "stats" | "log" | "lists" | "clients" | "settings";
type Part = "status" | "stats" | "log" | "check";
type Query = { search: string; result: string; client: string };
const VIEWS: Array<[Tab, string]> = [
  ["stats", T("Сводка")],
  ["log", T("Журнал")],
  ["lists", T("Списки и правила")],
  ["clients", T("Клиенты")],
  ["settings", T("Настройки")],
];
const STEP = 500,
  MOST = 5000;

const [sub, showSub] = createSignal<Tab>("stats", { ownedWrite: true });
const [period, setPeriod] = createSignal(86_400);
// Without the section in the configuration there is nothing but that.
const [state, setState] = createSignal<AdblockStatus | { configured: false } | null>(null);
const status = (): AdblockStatus | null => {
  const s = state();
  return s?.configured ? s : null;
};
const [stats, setStats] = createSignal<AdblockStats | null>(null);
const [query, setQuery] = createSignal<Query>({ search: "", result: "all", client: "" }, { ownedWrite: true });
const [logPaused, setLogPaused] = createSignal(false);
const [limit, setLimit] = createSignal(STEP, { ownedWrite: true });
// `log` is what the table shows; `newer` — the last answer, while the rows must stay where they are.
const [log, setLog] = createSignal<AdblockLog | null>(null);
const [newer, setNewer] = createSignal<AdblockLog | null>(null);
const [asked, setAsked] = createSignal<{ domain: string; client: string } | null>(null);
const [checked, setChecked] = createSignal<Checked | null>(null);
const using = { pointer: false, focus: false };
const held = () => using.pointer || using.focus || limit() > STEP;
const periods = () => {
  const keep = status()?.retention || 0;
  return PERIODS.filter(([p], i) => !i || p <= keep);
};
const shownPeriod = () => (periods().some(([p]) => p === period()) ? period() : (periods().at(-1)?.[0] ?? period()));

type Checked = AdblockVerdict & { domain: string };
const turn: Partial<Record<Part, number>> = {};
// The reader asked for other rows and has not got them: a poll that overtakes the question brings them.
let owed = false;
/** Asks for one part of the page; an answer overtaken by a newer question is dropped. */
async function get<V>(name: Part, path: string, body?: object): Promise<V | null> {
  const n = (turn[name] || 0) + 1;
  turn[name] = n;
  const value = await api<V>(path, body);
  return n === turn[name] ? value : null;
}
const PARTS: Record<Part, (fresh?: boolean) => Promise<void>> = {
  status: async () => {
    const v = await get<AdblockStatus | { configured: false }>("status", "adblock/status");
    if (v) {
      setState(v);
    }
  },
  stats: async () => {
    const v = await get<AdblockStats>("stats", "adblock/stats?period=" + shownPeriod());
    if (v) {
      setStats(v);
    }
  },
  log: async (fresh = false) => {
    owed ||= fresh;
    if (logPaused() && log() && !owed) {
      return;
    }
    const q = query(),
      v = await get<AdblockLog>(
        "log",
        `adblock/log?limit=${owed ? limit() : STEP}&search=${encodeURIComponent(q.search.trim())}&result=${q.result}&client=${encodeURIComponent(q.client)}`,
      );
    if (!v) {
      return;
    }
    if (owed || !log() || !held()) {
      owed = false;
      setLog(v);
      setNewer(null);
    } else {
      setNewer(v);
    }
  },
  check: async () => {
    const question = asked();
    if (!question) {
      return;
    }
    const v = await get<Checked>("check", "adblock/check", question);
    if (v) {
      setChecked(v);
    }
  },
};
const NEEDS: Record<Tab, Array<Part>> = {
  stats: ["status", "stats"],
  log: ["status", "log"],
  lists: ["status", "check"],
  clients: ["status", "stats"],
  settings: ["status"],
};
const HAVE: Record<Part, () => object | boolean | null> = { status: state, stats, log, check: () => true };
let loadedAt = 0,
  loading = 0;
/** Loads what the open tab shows and nothing else; `fresh` — the user asked for it. */
async function load(names = NEEDS[sub()], fresh = false) {
  // The server lists the module only while the section is there.
  if (!snap.v?.modules?.includes("adblock")) {
    if (snap.v) {
      setState({ configured: false });
    }
    return;
  }
  loadedAt = performance.now();
  // Without the section there is only the status; the rest is asked for once it appears.
  const none = state()?.configured === false;
  loading++;
  try {
    await Promise.all((none ? (["status"] as const) : names).map((n) => PARTS[n](fresh)));
  } finally {
    loading--;
  }
  flush();
  if (none && status()) {
    await load(names, fresh);
  }
}
// Without the connection the page says so itself, and takes it back when it returns.
const sorry = (e: unknown) => {
  if (!offline()) {
    failure(problemOf(e));
  }
};
/** Looks at the state again at once when the section is open. */
const look = () => {
  if (view.v === "adblock") {
    load().catch(() => {});
  }
};
// A choice of the reader: it waits for no action that runs and for no pause.
const reload = (names?: Array<Part>) => {
  flush();
  load(names, true).catch(sorry);
};
async function setSub(name: Tab): Promise<void> {
  if (name === sub()) {
    return;
  }
  showSub(name);
  flush();
  nav.moved(true);
  await load(NEEDS[name].filter((n) => !paused.v || !HAVE[n]())).catch(sorry);
}
nav.place("adblock", {
  read: () => ({
    sub: sub() === "stats" ? "" : sub(),
    params: sub() === "log" ? { q: query().search, client: query().client, result: query().result === "all" ? "" : query().result } : {},
  }),
  write: (p) => {
    showSub(VIEWS.find(([k]) => k === p.sub)?.[0] ?? "stats");
    if (p.sub === "log") {
      setQuery({ search: p.params.get("q") || "", client: p.params.get("client") || "", result: p.params.get("result") || "all" });
      setLimit(STEP);
    }
    flush();
    if (state()) {
      reload();
    }
  },
});
/** Opens the query log with a search, a client or a result. */
export function goAdblockLog({ search = "", client = "", result = "" }: Partial<Query> = {}): void {
  nav.go({ view: "adblock", sub: "log", params: { q: search, client, result } });
  requestAnimationFrame(() => {
    if (document.activeElement === document.body) {
      document.getElementById("ab-tab-log")?.focus();
    }
  });
}
nav.searchers.adblock = async () => {
  await setSub("log");
  requestAnimationFrame(() => document.getElementById("ab-search")?.focus());
};

const ofLists = (n: number) => plural(n, T("списка"), T("списков"), T("списков"));
/** How the filter is, by the strongest reason it does not work: `{ kind: ok | warn | bad, text }`. Takes `status.adblock` too. */
export const filterState = (a: AdblockSummary): { kind: "ok" | "warn" | "bad"; text: string } =>
  !a.enabled
    ? { kind: "bad", text: T("выключен в конфиге") }
    : a.no_dns
      ? { kind: "warn", text: T("без раздела dns не работает") }
      : a.stopped
        ? { kind: "warn", text: T("остановлен до перезапуска") }
        : a.paused_until
          ? { kind: "warn", text: T("на паузе до") + " " + clock(a.paused_until * 1000).slice(0, 5) }
          : a.loaded < a.total
            ? { kind: "warn", text: T`загружено ${a.loaded} из ${a.total} ${ofLists(a.total)}` }
            : { kind: "ok", text: T("фильтрует") };

const post = (path: string, body: object) => async () => {
  await api("adblock/" + path, body);
  await load();
};
const clean = () => draft.v === snap.v?.source;
/** The section as the draft has it; what the page read last may be from before an apply. */
const section = async (): Promise<AdblockSection> => {
  const s = snap.v,
    now = clean() && s?.revision === running() ? s?.view : undefined;
  return (now ?? (await api<PreviewAnswer>("preview", { source: draft.v })).config).sections?.adblock || {};
};
const rulesOf = (a: AdblockSection) => list(a.rules).map(String);
/** Takes item `i` out of `list`, which may be one value written without a list. */
const without = (from: unknown, path: Path, i: number): DraftStep =>
  Array.isArray(from) ? { op: "remove", path: [...path, i] } : { op: "set", path, value: "[]" };
/** Changes the draft by `steps` and applies it; a draft that had edits only takes them, and this is said. */
async function change(steps: Array<DraftStep>, done: string) {
  const alone = clean();
  setDraft((await api<{ source: string }>("draft", { source: draft.v, steps })).source);
  if (!alone) {
    toast(done + T(" — в черновике; черновик уже был изменён, примените его в разделе «Конфиг»"));
    return null;
  }
  await preview();
  const { closed } = await apply();
  await load();
  return closed ? " · " + counted(closed, T("соединение закрыто"), T("соединения закрыто"), T("соединений закрыто")) : "";
}
async function applied(steps: Array<DraftStep>, done: string) {
  const tail = await change(steps, done);
  if (tail !== null) {
    toast(done + tail, { action: saveAction() });
  }
}

const blocks = (v: AdblockVerdict) => v.result === "blocked" || v.result === "blocked_cname";
/** Lets a name through or blocks it by a rule of one's own that is strong enough, then asks the filter and says what came of it. */
async function decide(name: string, client: string, allow: boolean) {
  const look = () => api<Checked>("adblock/check", { domain: name, client }),
    was = await look();
  const by = (v: Checked) => (v.rule ? `: ${v.rule} · ${listName(v.list)}` : "");
  const told = (v: Checked) => (blocks(v) ? T`${name} блокируется` + by(v) : T`${name} не блокируется` + by(v));
  if (blocks(was) !== allow) {
    toast(T("Правило уже не нужно") + " · " + told(was));
    return;
  }
  const { rules } = await section(),
    own = rulesOf({ rules }),
    strong = /\$(.*,)?important/.test(was.rule || "") || (!allow && ["allowed", "rewritten"].includes(was.result));
  const rule = `${allow ? "@@" : ""}||${name}^${strong ? "$important" : ""}`,
    against = new Set([`${allow ? "" : "@@"}||${name}^`, `${allow ? "" : "@@"}||${name}^$important`]);
  // One's own rule that says the opposite goes away: two of the same strength would argue.
  const steps = own.flatMap((r, i) => (against.has(r) ? [without(rules, ["adblock", "rules"], i)] : [])).reverse();
  if (!own.includes(rule)) {
    steps.push({ op: "append", path: ["adblock", "rules"], value: quote(rule) });
  }
  if (!steps.length) {
    toast(T("Такое правило уже есть") + " · " + told(was), { bad: true });
    return;
  }
  const tail = await change(steps, T`Правило ${rule}`);
  if (tail === null) {
    return;
  }
  const now = await look(),
    done = blocks(now) !== allow;
  toast(told(now) + tail + (now.active ? "" : " · " + T("фильтр сейчас не работает")), { bad: !done, action: saveAction() });
}

/** Bars of all and blocked queries. The pointer, a finger or the arrow keys choose one and read it. */
function Chart(props: { series: AdblockStats["series"]; bucket: number }): JSX.Element {
  const [at, setAt] = createSignal(-1);
  const n = () => props.series.length,
    max = () => Math.max(1, ...props.series.map((s) => s[1]));
  const hourly = () => props.bucket === 3600,
    w = () => 720 / Math.max(1, n());
  // A day is counted by UTC: its noon has the same date almost everywhere.
  const name = (i: number) => (hourly() ? minute(props.series[i][0] * 1000) : shortDay((props.series[i][0] + 43_200) * 1000));
  const text = (i: number) =>
    props.series[i]
      ? T`${name(i)} · ${counted(props.series[i][1], T("запрос"), T("запроса"), T("запросов"))}, ${num(props.series[i][2])} заблокировано`
      : "";
  const ticks = () => (n() < 1 ? [] : [...new Set([0, 1, 2, 3].map((k) => Math.round((k * (n() - 1)) / 3)))]);
  const mid = (i: number) => ((i + 0.5) / n()) * 100;
  const rect = (i: number, v: number, cls: string): JSX.Element => {
    const h = Math.round((v / max()) * 104);
    return <rect class={cls} x={(i * w()).toFixed(1)} y={110 - h} width={Math.max(1, w() - 4).toFixed(1)} height={h} />;
  };
  const point = (e: PointerEvent & { currentTarget: HTMLElement }) => {
    const r = e.currentTarget.getBoundingClientRect();
    setAt(Math.max(0, Math.min(n() - 1, Math.floor(((e.clientX - r.left) / r.width) * n()))));
  };
  const keys = (e: KeyboardEvent) => {
    const last = n() - 1,
      i = at() < 0 ? last : at();
    const steps: Record<string, number | undefined> = {
        ArrowLeft: at() < 0 ? last : Math.max(0, i - 1),
        ArrowRight: Math.min(last, i + 1),
        Home: 0,
        End: last,
        Escape: -1,
      },
      next = steps[e.key];
    if (next === undefined) {
      return;
    }
    e.preventDefault();
    setAt(next);
  };
  return (
    <div class="ab-plot">
      <div
        id="ab-plot"
        class="ab-bars"
        tabindex="0"
        role="slider"
        aria-label={T("Запросы и блокировки")}
        aria-valuemin="0"
        aria-valuemax={n() - 1}
        aria-valuenow={at() < 0 ? n() - 1 : Math.min(at(), n() - 1)}
        aria-valuetext={text(at() < 0 ? n() - 1 : at())}
        onPointerMove={point}
        onPointerDown={point}
        onPointerLeave={(e) => {
          if (e.pointerType === "mouse") {
            setAt(-1);
          }
        }}
        onKeyDown={keys}
        onFocusIn={(e) => {
          if (at() < 0 && e.currentTarget.matches(":focus-visible")) {
            setAt(n() - 1);
          }
        }}
        onFocusOut={() => setAt(-1)}
      >
        <svg class="ab-chart" viewBox="0 0 720 112" preserveAspectRatio="none" aria-hidden="true">
          <Show when={at() >= 0 && at() < n()}>
            <rect class="at" x={(at() * w() - 2).toFixed(1)} y="0" width={w().toFixed(1)} height="112" />
          </Show>
          <For each={props.series} keyed={false}>
            {(s, i) => rect(i, s()[1], "all")}
          </For>
          <For each={props.series} keyed={false}>
            {(s, i) => rect(i, s()[2], "blk")}
          </For>
        </svg>
        <Show when={at() >= 0 && at() < n()}>
          <span id="ab-tip" class="ab-tip" style={{ left: mid(at()) + "%", transform: `translateX(-${mid(at())}%)` }}>
            {text(at())}
          </span>
        </Show>
      </div>
      <div class="ab-axis" aria-hidden="true">
        <For each={ticks()}>
          {(i, k) => (
            <span class={{ first: !k(), last: i === n() - 1 }} style={{ left: mid(i) + "%" }}>
              {hourly() && k() && i < n() - 1 ? clock(props.series[i][0] * 1000).slice(0, 5) : name(i)}
            </span>
          )}
        </For>
      </div>
    </div>
  );
}
const Bar = (props: { part: number; whole: number }): JSX.Element => {
  const p = () => (props.whole ? Math.min(1, props.part / props.whole) : 0),
    text = () => Math.round(p() * 100) + "%";
  return (
    <span class="meter" role="img" aria-label={text()} title={text()}>
      <b style={{ width: p() * 100 + "%" }} />
    </span>
  );
};
type TableProps<R> = {
  rows: Array<R>;
  by: (r: R) => string;
  head: Array<[title: string, cls?: string]>;
  children: (r: () => R) => JSX.Element;
  label: string;
  id?: string;
  class?: string;
  empty?: string;
};
const first = (r: [string, ...Array<number>]) => r[0];
/** A table that scrolls inside its card and keeps its rows from poll to poll. `head`: `[title, class]` of every column. */
const Table = <R,>(props: TableProps<R>): JSX.Element => (
  <Show when={props.rows.length} fallback={<p class="empty pad">{props.empty}</p>}>
    <div class="scroll">
      <table class={props.class} aria-label={props.label}>
        <thead>
          <tr>
            <For each={props.head}>
              {([title, cls]) =>
                title ? (
                  <th scope="col" class={cls}>
                    {title}
                  </th>
                ) : (
                  <td class="th" />
                )
              }
            </For>
          </tr>
        </thead>
        <tbody id={props.id}>
          <For each={props.rows} keyed={props.by}>
            {props.children}
          </For>
        </tbody>
      </table>
    </div>
  </Show>
);
const Pick = (props: { to: Partial<Query>; children: string }): JSX.Element => (
  <button
    type="button"
    class="link ell"
    title={visible(props.children) + " · " + T("Открыть в журнале")}
    onClick={() => goAdblockLog(props.to)}
  >
    {visible(props.children)}
  </button>
);
const addressOf = (who: string) => who.split(" · ")[0];

function Stats(): JSX.Element {
  const s = () => sure(stats()),
    st = () => sure(status());
  const pct = () => (s().total ? num(Math.round((s().blocked / s().total) * 1000) / 10) + "%" : "—");
  const counts = createMemo(() => new Map(s().lists));
  return (
    <>
      <div class="stats four">
        <div class="stat">
          <div class="k">{T("DNS-запросов")}</div>
          <div class="v">{num(s().total)}</div>
        </div>
        <div class="stat">
          <div class="k">{T("Заблокировано")}</div>
          <div class="v">
            <span class="bad">{num(s().blocked)}</span>
            <small>{pct()}</small>
          </div>
        </div>
        <div class="stat">
          <div class="k">{T("Разрешено белым списком")}</div>
          <div class="v">{num(s().allowed)}</div>
        </div>
        <div class="stat">
          <div class="k">{T("Среднее время")}</div>
          <div class="v">{s().total ? ms(s().micros / s().total) : "—"}</div>
          <div class="s">
            {T("из кэша")} {s().total ? Math.round((s().cached / s().total) * 100) : 0}%
          </div>
        </div>
      </div>
      <div class="card">
        <header>
          <h3>{s().bucket === 3600 ? T("Запросы по часам") : T("Запросы по дням")}</h3>
          <span class="sp" />
          <span class="legend-keys">
            <span class="key all">■</span> {T("все")} <span class="key blk">■</span> {T("заблокированные")}
          </span>
          <span class="muted small" id="ab-keep">
            {T("хранится")} {keeps(st().retention)}
          </span>
          <div class="seg" role="group" id="ab-period" aria-label={T("Период")}>
            <For each={periods()}>
              {([p, name]) => (
                <button
                  type="button"
                  class={{ on: shownPeriod() === p }}
                  aria-pressed={flag(shownPeriod() === p)}
                  onClick={() => {
                    setPeriod(p);
                    reload(["stats"]);
                  }}
                >
                  {name}
                </button>
              )}
            </For>
          </div>
        </header>
        <div class="pad">
          <Chart series={s().series} bucket={s().bucket} />
        </div>
      </div>
      <p class="muted small ab-note" id="ab-days">
        {T("В таблицах ниже")}:{" "}
        {shownPeriod() === 86_400 ? T("сегодня и вчера целиком, UTC") : T`${shownPeriod() / 86_400} дней и сегодня, целыми сутками UTC`}
      </p>
      <div class="grid3">
        <div class="card">
          <header>
            <h3>{T("Чаще блокируются")}</h3>
          </header>
          <Table
            label={T("Чаще блокируются")}
            rows={s().top_blocked}
            by={first}
            empty={T("Блокировок не было.")}
            head={[[T("Домен")], [T("Блокировок"), "r"]]}
          >
            {(r) => (
              <tr>
                <td class="ell">
                  <Pick to={{ search: r()[0], result: "blocked" }}>{r()[0]}</Pick>
                </td>
                <td class="r">{num(r()[1])}</td>
              </tr>
            )}
          </Table>
        </div>
        <div class="card">
          <header>
            <h3>{T("Чаще запрашиваются")}</h3>
          </header>
          <Table
            label={T("Чаще запрашиваются")}
            rows={s().top_queried}
            by={first}
            empty={T("Запросов не было.")}
            head={[[T("Домен")], [T("Запросов"), "r"]]}
          >
            {(r) => (
              <tr>
                <td class="ell">
                  <Pick to={{ search: r()[0] }}>{r()[0]}</Pick>
                </td>
                <td class="r">{num(r()[1])}</td>
              </tr>
            )}
          </Table>
        </div>
        <div class="card">
          <header>
            <h3>{T("Клиенты · доля блокировок")}</h3>
          </header>
          <Table
            label={T("Клиенты · доля блокировок")}
            rows={s().top_clients}
            by={first}
            empty={T("Клиентов не было.")}
            head={[[T("Клиент")], [T("Запросов"), "r"], [T("Доля")]]}
          >
            {(r) => (
              <tr>
                <td class="ell">
                  <Pick to={{ client: addressOf(r()[0]) }}>{r()[0]}</Pick>
                </td>
                <td class="r">{num(r()[1])}</td>
                <td>
                  <Bar part={r()[2]} whole={r()[1]} />
                </td>
              </tr>
            )}
          </Table>
        </div>
      </div>
      <div class="grid2 even">
        <div class="card">
          <header>
            <h3>{T("Срабатывания по спискам")}</h3>
          </header>
          <Table
            label={T("Списки")}
            rows={st().lists}
            by={(l) => l.kind + l.name}
            head={[[T("Список")], [T("Правил"), "r"], [T("Блокировок"), "r"]]}
          >
            {(l) => (
              <tr>
                <td>{listName(l().name)}</td>
                <td class="r">{l().loaded ? num(l().rules) : "—"}</td>
                <td class="r">{l().kind === "allow" ? "—" : num(counts().get(l().name) || 0)}</td>
              </tr>
            )}
          </Table>
        </div>
        <div class="card">
          <header>
            <h3>{T("Вышестоящие DNS-серверы")}</h3>
          </header>
          <Table
            label={T("DNS-сервер")}
            rows={s().upstreams}
            by={first}
            empty={T("Запросов к вышестоящим серверам не было.")}
            head={[[T("DNS-сервер")], [T("Запросов"), "r"], [T("Среднее"), "r"], ["Adblock"]]}
          >
            {(r) => (
              <tr>
                <td>{r()[0]}</td>
                <td class="r">{num(r()[1])}</td>
                <td class="r">{ms(r()[2] / Math.max(1, r()[1]))}</td>
                <td>
                  {r()[3] >= r()[1] ? (
                    <span class="muted">{T("пропуск (skip_adblock)")}</span>
                  ) : r()[3] ? (
                    <span class="warn">
                      {T("частично (")}
                      {num(r()[3])} {T("без проверки)")}
                    </span>
                  ) : (
                    <span class="ok">{T("фильтруется")}</span>
                  )}
                </td>
              </tr>
            )}
          </Table>
        </div>
      </div>
    </>
  );
}

const WHY: Record<string, string> = {
  paused: T("фильтр был на паузе"),
  stopped: T("фильтр был остановлен"),
  off: T("Adblock был выключен в конфиге"),
  skip_adblock: T("DNS-сервер с skip_adblock"),
};
const whyNot = (e: AdblockVerdict) =>
  e.reason === "client" ? T`фильтр выключен для клиента ${e.who}` : WHY[e.reason ?? ""] || T("причина неизвестна");

function Log(): JSX.Element {
  let typing: Timer, box!: HTMLDivElement;
  const set = (patch: Partial<Query>) => {
    clearTimeout(typing);
    setQuery({ ...query(), ...patch });
    setLimit(STEP);
    flush();
    nav.moved();
    reload(["log"]);
  };
  const entries = () => sure(log()).entries,
    shown = () => entries().length,
    all = () => sure(log()).matched;
  const fresh = createMemo(() => {
    const top = log()?.entries[0]?.id || 0;
    return newer()?.entries.filter((e) => e.id > top).length || 0;
  });
  const more = async (n: number) => {
    const below = document.activeElement?.closest(".ab-more");
    setLimit(n);
    flush();
    try {
      await load(["log"], true);
    }
    // The button pressed may be gone with its rows: the one beside it takes the focus.
    finally {
      if (document.activeElement === document.body) {
        below?.querySelector("button")?.focus({ preventScroll: true });
      }
    }
  };
  const newest = async () => {
    const pressed = box.querySelector(".ab-fresh")?.contains(document.activeElement);
    box.scrollIntoView({ block: "nearest" });
    setLogPaused(false);
    await more(STEP).catch(sorry);
    // The button is gone with what it counted: the focus stays in the table.
    if (pressed && document.activeElement === document.body) {
      (box.querySelector<HTMLElement>("tbody button") || document.getElementById("ab-search"))?.focus({ preventScroll: true });
    }
  };
  // The rows stand still while someone points at them or has the focus in them; then the news is shown.
  const use = (what: keyof typeof using, on: boolean) => {
    using[what] = on;
    if (!held() && newer() && !logPaused()) {
      setLog(newer());
      setNewer(null);
    }
  };
  onSettled(() => () => {
    clearTimeout(typing);
    Object.assign(using, { pointer: false, focus: false });
  });
  const clients = () => [...new Set([...sure(log()).clients, ...(query().client ? [query().client] : [])])];
  const badge = (e: LogEntry): JSX.Element =>
    blocks(e) ? (
      <span class="tag bad">{e.result === "blocked" ? T("заблокирован") : T("заблокирован по CNAME")}</span>
    ) : e.result === "allowed" ? (
      <span class="tag ok">{T("белый список")}</span>
    ) : e.result === "rewritten" ? (
      <span class="tag">{T("переписан")}</span>
    ) : e.result === "failed" ? (
      <span class="bad">{T("ошибка")}</span>
    ) : (
      <span class="ok">{T("ответ")}</span>
    );
  const rule = (e: LogEntry): JSX.Element =>
    e.result === "blocked_cname" ? (
      <>
        {e.target?.includes(":") || /^\d/.test(e.target || "") ? T("адрес") : "CNAME"} → <code>{e.target}</code> · {listName(e.list)}
      </>
    ) : e.rule ? (
      <>
        <code>{e.rule}</code> <span class="muted">{listName(e.list)}</span>
      </>
    ) : e.result === "not_checked" ? (
      <span class="muted">
        {T("не проверялся")}: {whyNot(e)}
      </span>
    ) : (
      ""
    );
  return (
    <>
      <div class="bar">
        <label class="search">
          <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
            <circle cx="11" cy="11" r="6.5" />
            <path d="M16 16l4 4" />
          </svg>
          <input
            id="ab-search"
            data-search
            type="search"
            aria-label={T("Поиск")}
            placeholder={T("Домен, клиент, правило")}
            value={query().search}
            onInput={(e) => {
              const v = e.currentTarget.value;
              clearTimeout(typing);
              typing = setTimeout(() => set({ search: v }), 250);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                set({ search: e.currentTarget.value });
              }
            }}
          />
        </label>
        <select id="ab-result" aria-label={T("Результат")} value={query().result} onChange={(e) => set({ result: e.currentTarget.value })}>
          <option value="all">{T("Все результаты")}</option>
          <option value="blocked">{T("Заблокированные")}</option>
          <option value="allowed">{T("Белый список")}</option>
          <option value="rewritten">{T("Переписанные ($dnsrewrite)")}</option>
          <option value="not_checked">{T("Не проверялись")}</option>
        </select>
        <select id="ab-client" aria-label={T("Клиент")} value={query().client} onChange={(e) => set({ client: e.currentTarget.value })}>
          <option value="">{T("Все клиенты")}</option>
          <For each={clients()} keyed={(c) => c}>
            {(c) => (
              <option value={c()} selected={c() === query().client}>
                {c()}
              </option>
            )}
          </For>
        </select>
        <button
          type="button"
          id="ab-log-pause"
          class="ghost"
          aria-pressed={flag(logPaused())}
          title={T("Не обновлять журнал: фильтр продолжает работать")}
          onClick={() => {
            setLogPaused(!logPaused());
            flush();
            if (!logPaused()) {
              reload(["log"]);
            }
          }}
        >
          {logPaused() ? "▶ " + T("Продолжить") : "❚❚ " + T("Пауза")}
        </button>
      </div>
      <div
        class="card"
        id="ab-log"
        ref={(el) => (box = el)}
        onPointerEnter={(e) => {
          if (e.pointerType === "mouse") {
            use("pointer", true);
          }
        }}
        onPointerLeave={() => use("pointer", false)}
        onFocusIn={() => use("focus", true)}
        onFocusOut={(e) => {
          if (!holds(box, e.relatedTarget)) {
            use("focus", false);
          }
        }}
      >
        <div class="ab-fresh">
          <Fresh count={fresh()} onClick={newest} />
        </div>
        <div class="scroll">
          <table class="ab-log" aria-label={T("Журнал запросов")}>
            <thead>
              <tr>
                <th scope="col">{T("Время")}</th>
                <th scope="col">{T("Клиент")}</th>
                <th scope="col">{T("Запрос")}</th>
                <th scope="col">{T("Результат")}</th>
                <th scope="col">{T("Правило · список")}</th>
                <th scope="col">{T("DNS-сервер · время")}</th>
                <td class="th" />
              </tr>
            </thead>
            <tbody id="ab-rows">
              <For
                each={entries()}
                keyed={(e) => e.id}
                fallback={
                  <tr class="none">
                    <td colspan="7" class="empty">
                      {T("Запросов по этому фильтру нет.")}
                    </td>
                  </tr>
                }
              >
                {(row) => {
                  const e = row();
                  return (
                    <tr>
                      <td class="time">
                        <time title={dateTime(e.time)}>{clock(e.time)}</time>
                      </td>
                      <td class="who">
                        <button
                          type="button"
                          class="link"
                          title={T("Соединения этого клиента")}
                          onClick={() => goConnections({ client: e.client })}
                        >
                          {e.client}
                        </button>
                        <Show when={e.who}>
                          <span class="sub">{e.who}</span>
                        </Show>
                      </td>
                      <td class="name">
                        {visible(e.name)} <span class="tag">{e.qtype}</span>
                      </td>
                      <td class="res">{badge(e)}</td>
                      <td class="wrap why">{rule(e)}</td>
                      <td class="muted srv">
                        {e.upstream || "—"} · {e.cached ? T("кэш") : ms(e.micros)}
                      </td>
                      <td class="r do">
                        <Show when={!e.reason}>
                          <Act
                            class="small"
                            label={(blocks(e) ? T("Разблокировать") : T("Заблокировать")) + " " + e.name}
                            busy={T("Применяется…")}
                            run={() => decide(e.name, e.client, blocks(e))}
                          >
                            {blocks(e) ? T("Разблокировать") : T("Заблокировать")}
                          </Act>
                        </Show>
                      </td>
                    </tr>
                  );
                }}
              </For>
            </tbody>
          </table>
        </div>
      </div>
      <div class="inline ab-more">
        <span id="ab-count">
          {shown() < all() ? T`Показаны последние ${num(shown())} из ${num(all())}` : T`Показаны все: ${num(all())}`}
        </span>
        <Show when={shown() < all() && limit() < MOST}>
          <button type="button" id="ab-more" onClick={() => void more(Math.min(MOST, limit() + STEP)).catch(sorry)}>
            {T("Показать ещё")}
          </button>
        </Show>
        <Show when={limit() > STEP}>
          <button type="button" id="ab-less" onClick={() => void newest()}>{T`К последним ${num(STEP)}`}</button>
          <span class="muted small">
            {T`Показано больше ${num(STEP)} записей: сами они не обновляются.`}
            {shown() < all() && limit() >= MOST ? " " + T("Дальше — поиском или в файле журнала.") : ""}
          </span>
        </Show>
      </div>
      <p class="muted small ab-note">
        {T("Журнал — последние")} {num(status()?.log_size)} {T("запросов в памяти")}
        {status()?.log_file ? T(", копия в ") + status()?.log_file : ""}.{" "}
        {T(
          "«Разблокировать» и «Заблокировать» добавляют правило в «Свои правила» и сразу применяют его; прежнее своё правило о том же домене убирается.",
        )}
      </p>
    </>
  );
}

const PROBLEMS: Record<string, string> = {
  syntax: T("не правило"),
  modifier: T("модификатор {} не для DNS"),
  value: T("у {} нет значения"),
  regex: T("ошибка в регулярном выражении"),
};
// A list from a file is not quoted, so an unknown modifier of it has no name.
const problem = (w: ListWarning) =>
  w.problem === "modifier" && !w.what
    ? T("модификатор не для DNS")
    : (PROBLEMS[w.problem ?? ""] || PROBLEMS.syntax).replace("{}", w.what || "");
const skipText = (w: ListWarning) => T`строка ${num(w.line)}: ` + problem(w);
const fault = (e: string) =>
  /unexpected status: (\d+)/.test(e)
    ? T`сервер ответил ${/status: (\d+)/.exec(e)?.[1]}`
    : /timed out/.test(e)
      ? T("сервер не ответил")
      : /refused/.test(e)
        ? T("в соединении отказано")
        : e;
const sectionOf = (l: { kind: string }): ["adblock", "allow_lists" | "lists"] => ["adblock", l.kind === "allow" ? "allow_lists" : "lists"];

function ListState(props: { list: FilterList }): JSX.Element {
  const l = () => props.list,
    [open, setOpen] = createSignal(false);
  return (
    <div class="ab-state">
      <Show when={l().enabled} fallback={<span class="muted">{T("выключен")}</span>}>
        <Show when={l().updating}>
          <span>
            <span class="spin" aria-hidden="true" />
            {l().loaded ? T("обновляется…") : T("загружается…")}
          </span>
        </Show>
        <Show when={l().loaded && l().updated}>
          <span class="muted" title={dateTime(Number(l().updated) * 1000)}>
            {T("обновлён")} {ago(Number(l().updated) * 1000, snap.get()?.now_ms)}
          </span>
        </Show>
        <Show when={!l().loaded && !l().updating && !l().error}>
          <span class="muted">{T("загружается…")}</span>
        </Show>
        <Show when={l().error}>
          <span class="bad">
            {T("ошибка")}: {fault(l().error ?? "")} ·{" "}
            {l().loaded ? T`работает версия от ${minute(Number(l().updated) * 1000)}` : T("правил пока нет")}
            {l().next_try && !l().updating ? " · " + T`следующая попытка в ${clock(Number(l().next_try) * 1000)}` : ""}
          </span>
        </Show>
        <Show when={l().skipped}>
          <button
            type="button"
            class="link warn"
            aria-expanded={flag(open())}
            title={l().warnings.map(skipText).join("\n")}
            onClick={() => setOpen(!open())}
          >
            {plural(l().skipped, T("пропущена"), T("пропущены"), T("пропущено"))}{" "}
            {counted(l().skipped, T("строка"), T("строки"), T("строк"))}
          </button>
          <Show when={open()}>
            <For each={l().warnings}>{(w) => <span class="small">{skipText(w)}</span>}</For>
          </Show>
        </Show>
      </Show>
    </div>
  );
}
type ListRowsProps = { id: string; label: string; lists: Array<FilterList>; empty: string };
function ListRows(props: ListRowsProps): JSX.Element {
  const toggle = (l: FilterList, el: HTMLInputElement) =>
    action(async () => {
      try {
        const where = sectionOf(l),
          path = [...where, l.name],
          raw = (await section())[where[1]]?.[l.name],
          done = T`Список «${l.name}» ${l.enabled ? T("выключен") : T("включён")}`;
        if ((raw?.enabled !== false) === l.enabled) {
          await applied(
            l.enabled
              ? [{ op: "set", path: [...path, "enabled"], value: "false", short: "url" }]
              : [{ op: "remove", path: [...path, "enabled"] }],
            done,
          );
        } else {
          toast(done + T(" — уже в черновике"));
        }
      } finally {
        await load();
        el.checked = !!status()?.lists.find((x) => x.name === l.name && x.kind === l.kind)?.enabled;
      }
    });
  const update = (l: FilterList) =>
    action(async () => {
      const r = await api<{ started: number }>("adblock/update", { name: l.name, kind: l.kind });
      await load(["status"]);
      toast(r.started ? T`Обновление «${l.name}» запущено` : T`«${l.name}» уже обновляется`);
    });
  const remove = async (l: FilterList, el: HTMLElement) => {
    const a = await section().catch((error: unknown) => failure(problemOf(error)));
    if (!a) {
      return;
    }
    const users = Object.entries(a.clients || {}).filter(([, v]) => l.kind === "block" && list(v.lists).includes(l.name));
    const text = [
      l.enabled && l.rules
        ? T`Из конфига уйдёт запись списка, ${counted(l.rules, T("правило"), T("правила"), T("правил"))} ${plural(l.rules, T("перестанет"), T("перестанут"), T("перестанут"))} действовать.`
        : T("Из конфига уйдёт запись списка."),
      ...(users.length ? [T`Он назван и у клиентов: ${users.map(([k]) => k).join(", ")}. Там он тоже будет убран.`] : []),
    ].join(" ");
    if (!(await ask({ title: T`Удалить список «${l.name}»?`, text, ok: T("Удалить"), danger: true }))) {
      return;
    }
    await run(
      el,
      () =>
        applied(
          [
            ...users.map(([k, v]) => without(v.lists, ["adblock", "clients", k, "lists"], list(v.lists).indexOf(l.name))),
            { op: "remove", path: [...sectionOf(l), l.name] },
          ],
          T`Список «${l.name}» удалён`,
        ),
      { focus: "#ab-add-" + l.kind },
    );
  };
  return (
    <Table
      class="ab-lists"
      id={props.id}
      label={props.label}
      rows={props.lists}
      by={(l) => l.kind + "/" + l.name}
      empty={props.empty}
      head={[[""], [T("Имя")], [T("Источник")], [T("Правил"), "r"], [T("Состояние")], [""]]}
    >
      {(l) => (
        <tr class={{ off: !l().enabled }}>
          <td class="on">
            <input
              type="checkbox"
              class="switch"
              checked={l().enabled}
              disabled={locked() || offline()}
              aria-label={T("Список") + " " + l().name + " " + T("включён")}
              onChange={(e) => void toggle(l(), e.currentTarget)}
            />
          </td>
          <td class="name">{l().name}</td>
          <td class="muted wrap src">
            <span>{l().source.url || l().source.path}</span>
            <Show when={l().source.url}>
              <span class="sub">
                {every(l().source.update ?? 0)}
                {l().source.via ? T(" · через ") + l().source.via : ""}
              </span>
            </Show>
          </td>
          <td class="r num" data-unit={plural(l().rules, T("правило"), T("правила"), T("правил"))}>
            {l().loaded ? num(l().rules) : "—"}
          </td>
          <td class="wrap st">
            <ListState list={l()} />
          </td>
          <td class="r do">
            <Act
              class="small"
              id={`ab-update-${l().kind}-${l().name}`}
              attrs={{ "data-update": l().name }}
              label={l().updating ? undefined : T("Обновить") + " " + l().name}
              disabled={!l().enabled}
              busy={T("Обновляется…")}
              onClick={() => (l().updating ? toast(T`«${l().name}» уже обновляется`) : update(l()))}
            >
              {l().updating ? (
                <>
                  <span class="spin" aria-hidden="true" />
                  {T("Обновляется…")}
                </>
              ) : (
                T("Обновить")
              )}
            </Act>
            <Act
              class="small ghost danger"
              attrs={{ "data-remove": l().name }}
              label={T("Удалить список") + " " + l().name}
              busy={T("Удаляется…")}
              onClick={(e) => remove(l(), e.currentTarget)}
            >
              {T("Удалить")}
            </Act>
          </td>
        </tr>
      )}
    </Table>
  );
}
function AddList(props: { kind: FilterList["kind"]; onClose: () => void }): JSX.Element {
  const [error, setError] = createSignal<{ field: "name" | "url"; text: string } | null>(null);
  let name!: HTMLInputElement, url!: HTMLInputElement;
  const bad = (field: "name" | "url", text: string) => {
    setError({ field, text });
    flush();
    (field === "name" ? name : url).focus();
  };
  const submit = (e: SubmitEvent) => {
    e.preventDefault();
    const tag = name.value.trim(),
      from = url.value.trim(),
      where = sectionOf({ kind: props.kind }),
      path = [...where, tag];
    if (!/^[\p{L}\p{N}_-]{1,64}$/u.test(tag)) {
      bad("name", T("Имя — буквы, цифры, «-» и «_», до 64 знаков."));
      return;
    }
    if (tag === "rules" || status()?.lists.some((l) => l.name === tag)) {
      bad("name", T`Список «${tag}» уже есть.`);
      return;
    }
    if (!/^https?:$/.test(URL.canParse(from) ? new URL(from).protocol : "")) {
      bad("url", T("Нужен адрес, который начинается с https:// или http://."));
      return;
    }
    setError(null);
    void run(
      e.submitter,
      async () => {
        try {
          if (Object.hasOwn((await section())[where[1]] || {}, tag)) {
            bad("name", T`Список «${tag}» уже есть.`);
            return;
          }
          const done = T`Список «${tag}» добавлен`,
            tail = await change([{ op: "set", path, value: "url: " + quote(from) }], done);
          if (tail !== null) {
            await api("adblock/update", { name: tag, kind: props.kind });
            await load(["status"]);
            toast(done + T(" и скачивается") + tail, { action: saveAction() });
          }
          props.onClose();
        } catch (error_) {
          const failed = problemOf(error_);
          if (clean() && !failed.shown) {
            bad("url", failed.message);
            return;
          }
          // The list is in the draft already: only its check or its applying failed.
          props.onClose();
          throw failed;
        }
      },
      { focus: "#ab-add-" + props.kind },
    );
  };
  return (
    <Modal
      title={props.kind === "allow" ? T("Новый белый список") : T("Новый чёрный список")}
      returnTo={"#ab-add-" + props.kind}
      onClose={props.onClose}
    >
      <form id="ab-add-form" class="stack" novalidate onSubmit={submit}>
        <label class="ab-field">
          {T("Имя")}
          <input
            id="ab-list-name"
            autofocus
            ref={(el) => (name = el)}
            placeholder="extra"
            autocomplete="off"
            aria-invalid={flag(error()?.field === "name")}
            aria-describedby="ab-add-error"
          />
        </label>
        <label class="ab-field">
          URL
          <input
            id="ab-list-url"
            type="url"
            ref={(el) => (url = el)}
            placeholder="https://lists.example.org/extra.txt"
            autocomplete="off"
            aria-invalid={flag(error()?.field === "url")}
            aria-describedby="ab-add-error"
          />
        </label>
        <p id="ab-add-error" class="bad" role="alert">
          {error()?.text}
        </p>
        <p class="muted small">
          {T("Список скачается сразу и будет обновляться раз в сутки. Другой срок и выход для загрузки задаются в YAML.")}
        </p>
        <div class="actions">
          <Act type="submit" class="primary" busy={T("Добавляется…")}>
            {T("Добавить")}
          </Act>
          <button type="button" onClick={props.onClose}>
            {T("Отмена")}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function OwnRules(): JSX.Element {
  const own = () => sure(status()?.lists.find((l) => l.kind === "rules"));
  const rows = createMemo(() => {
    const seen = new Map<string, number>();
    return own().source.map((text, i) => {
      const nth = (seen.get(text) ?? 0) + 1;
      seen.set(text, nth);
      return { text, nth, wrong: own().warnings.find((w) => w.line === i + 1) };
    });
  });
  const [error, setError] = createSignal("");
  let field!: HTMLInputElement;
  const add = (e: SubmitEvent) => {
    e.preventDefault();
    const text = field.value.trim();
    const refuse = (why: string) => {
      setError(why);
      flush();
      field.focus();
    };
    if (!text) {
      refuse(T("Введите правило."));
      return;
    }
    void run(e.submitter, async () => {
      const r = await api<ListWarning & { comment: boolean }>("adblock/rule", { text });
      if (r.problem || r.comment) {
        refuse(
          T("Правило не принято") +
            ": " +
            problem(r) +
            ". " +
            T("Пример: ||ads.example.org^ блокирует домен, @@||shop.example.com^ разрешает."),
        );
        return;
      }
      if (rulesOf(await section()).includes(text)) {
        refuse(T("Такое правило уже есть") + ".");
        return;
      }
      await applied([{ op: "append", path: ["adblock", "rules"], value: quote(text) }], T`Правило ${text} добавлено`);
      if (field.value.trim() === text) {
        field.value = "";
      }
      setError("");
    });
  };
  const remove = (row: { text: string; nth: number }) => async () => {
    const { rules } = await section(),
      at = rulesOf({ rules })
        .flatMap((r, i) => (r === row.text ? [i] : []))
        .at(row.nth - 1);
    if (at === undefined) {
      toast(T("Этого правила уже нет в черновике"));
      return;
    }
    await applied([without(rules, ["adblock", "rules"], at)], T`Правило ${row.text} удалено`);
  };
  return (
    <div class="card">
      <header>
        <h3>{T("Свои правила")}</h3>
        <span class="muted small">{num(rows().length)}</span>
        <Hint
          text={T("Синтаксис AdGuard DNS: ||домен^, @@ — исключение, $important, $client, $dnstype, $dnsrewrite, $badfilter, /regex/.")}
        />
        <span class="sp" />
        <button type="button" onClick={() => void openYamlAt("adblock.rules")}>
          {T("Изменить в конфиге")}
        </button>
      </header>
      <div class="pad">
        <form id="ab-rule-form" class="inline" onSubmit={add} novalidate>
          <input
            id="ab-rule"
            ref={(el) => (field = el)}
            class="mono"
            placeholder="||ads.example.org^"
            aria-label={T("Новое правило")}
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            aria-invalid={flag(!!error())}
            aria-describedby="ab-rule-error"
            onInput={() => setError("")}
          />
          <Act type="submit" id="ab-rule-add" busy={T("Добавляется…")}>
            {T("Добавить")}
          </Act>
        </form>
        <p id="ab-rule-error" class="bad" role="alert">
          {error()}
        </p>
        <Show when={rows().length} fallback={<p class="muted">{T("Своих правил нет. Их добавляют здесь или кнопками в журнале.")}</p>}>
          <ul id="ab-own" class="ab-own">
            <For each={rows()} keyed={(r) => r.nth + r.text}>
              {(r) => (
                <li data-row>
                  <span class="ab-text">
                    <code>{r().text}</code>
                    <Show when={r().wrong}>{(wrong) => <span class="warn small">{problem(wrong())}</span>}</Show>
                  </span>
                  <Act class="small ghost danger" label={T("Удалить правило") + " " + r().text} busy={T("Удаляется…")} run={remove(r())}>
                    {T("Удалить")}
                  </Act>
                </li>
              )}
            </For>
          </ul>
        </Show>
      </div>
    </div>
  );
}

function Check(): JSX.Element {
  const [error, setError] = createSignal(""),
    last = untrack(asked)?.domain || "";
  let domain!: HTMLInputElement, client!: HTMLSelectElement;
  const check = (e: SubmitEvent & { currentTarget: HTMLFormElement }) => {
    e.preventDefault();
    domain.value = domain.value.trim();
    if (!e.currentTarget.reportValidity()) {
      return;
    }
    void run(e.submitter, async () => {
      setAsked({ domain: domain.value, client: client.value });
      flush();
      setChecked(null);
      setError("");
      try {
        await PARTS.check();
      } catch (error_) {
        const failed = problemOf(error_);
        setAsked(null);
        if (failed.shown) {
          throw failed;
        }
        setError(failed.message);
        domain.focus();
      }
    });
  };
  const verdict = (r: Checked) =>
    r.result === "not_checked"
      ? T("не блокируется") + ": " + whyNot(r)
      : blocks(r)
        ? T("заблокирован правилом")
        : r.result === "rewritten"
          ? T("переписан правилом")
          : r.result === "allowed"
            ? T("не блокируется: разрешён правилом")
            : T("не блокируется");
  return (
    <div class="card">
      <header>
        <h3>{T("Проверить домен")}</h3>
      </header>
      <div class="pad">
        <form id="ab-check" class="inline" onSubmit={check}>
          <input
            id="ab-domain"
            ref={(el) => {
              domain = el;
              el.value = last;
            }}
            placeholder={T("ads.example.com или URL")}
            aria-label={T("Домен или адрес страницы")}
            autocapitalize="off"
            spellcheck="false"
            required
            aria-invalid={flag(!!error())}
            aria-describedby="ab-check-error"
            onInput={() => setError("")}
          />
          <select id="ab-check-client" ref={(el) => (client = el)} aria-label={T("Для какого клиента")}>
            <option value="">{T("Любой клиент")}</option>
            <For each={status()?.clients ?? []} keyed={(c) => c.name}>
              {(c) => (
                <option value={c().name} selected={c().name === asked()?.client}>
                  {c().name}
                </option>
              )}
            </For>
          </select>
          <Act type="submit" busy={T("Проверяется…")}>
            {T("Проверить")}
          </Act>
        </form>
        <p id="ab-check-error" class="bad" role="alert">
          {error()}
        </p>
        <div id="ab-checked" aria-live="polite">
          <Show when={asked() && checked()}>
            {(r) => (
              <>
                <p>
                  <span class="mono">{r().domain}</span>: <b class={blocks(r()) ? "bad" : "ok"}>{verdict(r())}</b>
                  {r().rule ? (
                    <>
                      {" "}
                      <code>{r().rule}</code> · {listName(r().list)}
                    </>
                  ) : (
                    ""
                  )}
                  {r().result === "rewritten" ? (
                    <>
                      {" "}
                      → <code>{r().target}</code>
                    </>
                  ) : (
                    ""
                  )}
                </p>
                <Show when={!r().active}>
                  <p class="warn">
                    {T("Сейчас фильтр")} {filterState(sure(status())).text}: {T("DNS отвечает на все запросы.")}
                  </p>
                </Show>
              </>
            )}
          </Show>
        </div>
      </div>
    </div>
  );
}

function Lists(): JSX.Element {
  const [adding, setAdding] = createSignal<FilterList["kind"] | null>(null);
  const of = (kind: FilterList["kind"]) => sure(status()).lists.filter((l): l is FilterList => l.kind === kind),
    moving = () => sure(status()).lists.some((l) => l.updating);
  const updateAll = async () => {
    const r = await api<{ started: number }>("adblock/update", {});
    await load(["status"]);
    toast(
      r.started ? T("Обновление запущено: ") + counted(r.started, T("список"), T("списка"), T("списков")) : T("Списки уже обновляются"),
    );
  };
  return (
    <>
      <div class="card">
        <header>
          <h3>{T("Чёрные списки")}</h3>
          <span class="sp" />
          <Act id="ab-update" busy={T("Обновляется…")} onClick={() => (moving() ? toast(T("Списки уже обновляются")) : action(updateAll))}>
            {moving() ? (
              <>
                <span class="spin" aria-hidden="true" />
                {T("Обновляется…")}
              </>
            ) : (
              T("Обновить все")
            )}
          </Act>
          <button type="button" onClick={() => void openYamlAt("adblock.lists")}>
            {T("Изменить в конфиге")}
          </button>
          <button type="button" id="ab-add-block" class="primary" onClick={() => setAdding("block")}>
            {T("Добавить список")}
          </button>
        </header>
        <ListRows id="ab-block" label={T("Списки")} lists={of("block")} empty={T("Списков нет.")} />
      </div>
      <div class="card">
        <header>
          <h3>{T("Белые списки")}</h3>
          <span class="sp" />
          <button type="button" id="ab-add-allow" aria-label={T("Добавить белый список")} onClick={() => setAdding("allow")}>
            {T("Добавить список")}
          </button>
        </header>
        <ListRows id="ab-allow" label={T("Белые списки")} lists={of("allow")} empty={T("Белых списков нет.")} />
      </div>
      <div class="grid2 even">
        <OwnRules />
        <Check />
      </div>
      <Show when={adding()} keyed>
        {(kind) => <AddList kind={kind} onClose={() => setAdding(null)} />}
      </Show>
    </>
  );
}

function Clients(): JSX.Element {
  const name = () => PERIODS.find(([p]) => p === shownPeriod())?.[1] ?? "";
  return (
    <div class="grid2 even">
      <div class="card">
        <header>
          <h3>{T("Настроенные клиенты")}</h3>
          <Hint text={T("Клиент выбирается по источнику (адрес или сеть), входу и пользователю; первый подходящий.")} />
          <span class="sp" />
          <button type="button" class="primary" onClick={() => void openYamlAt("adblock.clients")}>
            {T("Изменить в конфиге")}
          </button>
        </header>
        <Table
          class="ab-clients"
          label={T("Клиенты")}
          rows={sure(status()).clients}
          by={(c) => c.name}
          empty={T("Клиентов не задано: ко всем применяются все списки.")}
          head={[[T("Имя")], [T("Кто")], [T("Списки")]]}
        >
          {(c) => (
            <tr>
              <td>
                <button
                  type="button"
                  class="link"
                  title={T("Соединения этого клиента")}
                  onClick={() => goConnections({ client: c().user[0] || c().source[0]?.replace(/\/\d+$/, "") || c().name })}
                >
                  {c().name}
                </button>
              </td>
              <td class="wrap">
                {[...c().source, ...c().inbound.map((i) => T`вход ${i}`), ...c().user.map((u) => T`пользователь ${u}`)].join(", ")}
              </td>
              <td class="wrap">
                {c().enabled ? (
                  c().lists ? (
                    c().lists?.join(", ") || T("только свои правила")
                  ) : (
                    T("все списки")
                  )
                ) : (
                  <span class="warn">{T("фильтрация выключена")}</span>
                )}
              </td>
            </tr>
          )}
        </Table>
      </div>
      <div class="card">
        <header>
          <h3>
            {T("Активные клиенты ·")} {name()}
          </h3>
        </header>
        <Table
          label={T("Активные клиенты ·") + " " + name()}
          rows={sure(stats()).top_clients}
          by={first}
          empty={T("Запросов не было.")}
          head={[[T("Клиент")], [T("Запросов"), "r"], [T("Блокировок"), "r"], [T("Доля")]]}
        >
          {(r) => (
            <tr>
              <td class="ell">
                <Pick to={{ client: addressOf(r()[0]) }}>{r()[0]}</Pick>
              </td>
              <td class="r">{num(r()[1])}</td>
              <td class="r bad">{num(r()[2])}</td>
              <td>
                <Bar part={r()[2]} whole={r()[1]} />
              </td>
            </tr>
          )}
        </Table>
      </div>
    </div>
  );
}

const persist = () => {
  const on = !!status()?.enabled;
  return applied(
    [{ op: "set", path: ["adblock", "enabled"], value: String(!on) }],
    on ? T("Adblock выключен в конфиге") : T("Adblock включён в конфиге"),
  );
};
function Settings(): JSX.Element {
  const st = () => sure(status());
  const resp = () => {
    const { block_response: how } = st();
    return typeof how === "string" ? (how === "null_ip" ? T("0.0.0.0 и ::") : how.toUpperCase()) : list(how.ip).join(", ");
  };
  const yes = (v: boolean) => (v ? T("включено") : T("выключено")),
    days = () => keeps(st().retention);
  const clear = async (e: { currentTarget: HTMLElement }) => {
    const el = e.currentTarget;
    const text = (
      <>
        <p>{T("Вернуть это нельзя. Будут стёрты:")}</p>
        <ul id="ab-clear-list">
          <li>{T`статистика за ${days()}: графики и топы`}</li>
          <li>{T("журнал запросов в памяти")}</li>
          <Show when={st().log_file}>
            <li>
              {T("файлы журнала")} <code>{st().log_file}</code> {T("и")} <code>querylog.jsonl.1</code>
            </li>
          </Show>
        </ul>
      </>
    );
    if (!(await ask({ title: T("Очистить статистику и журнал?"), text, ok: T("Очистить"), danger: true }))) {
      return;
    }
    await run(el, async () => {
      await api("adblock/clear_stats", {});
      setLog(null);
      setNewer(null);
      setStats(null);
      setLimit(STEP);
      await load();
      toast(T("Статистика и журнал очищены"));
    });
  };
  return (
    <div class="grid2 even">
      <div class="card">
        <header>
          <h3>{T("Управление")}</h3>
        </header>
        <div class="pad stack">
          <div class="inline">
            <Show
              when={st().stopped}
              fallback={
                <Act id="ab-stop" focus="#ab-start" busy={T("Останавливается…")} run={post("stop", { stopped: true })}>
                  {T("Остановить до перезапуска")}
                </Act>
              }
            >
              <Act id="ab-start" focus="#ab-stop" busy={T("Запускается…")} run={post("stop", { stopped: false })}>
                {T("Запустить")}
              </Act>
            </Show>
            <Act id="ab-persist" busy={T("Применяется…")} run={persist}>
              {st().enabled ? T("Выключить в конфиге") : T("Включить в конфиге")}
            </Act>
            <Act id="ab-clear" class="ghost danger" busy={T("Очищается…")} onClick={clear}>
              {T("Очистить статистику")}
            </Act>
          </div>
          <p class="muted small">
            {T(
              "«Не фильтровать» и остановка действуют сразу и не трогают DNS, кэш и соединения; остановка держится до перезапуска процесса. «В конфиге» меняет adblock.enabled и применяет правку.",
            )}
          </p>
        </div>
      </div>
      <div class="card">
        <header>
          <h3>{T("Текущие настройки")}</h3>
          <span class="sp" />
          <button type="button" onClick={() => void openYamlAt("adblock")}>
            {T("Изменить в конфиге")}
          </button>
        </header>
        <table class="kv" aria-label={T("Настройки")}>
          <tbody>
            <tr>
              <th scope="row">{T("Ответ на блокировку")}</th>
              <td>
                {resp()} · TTL {duration(st().blocked_ttl * 1000).replaceAll(" ", "\u00a0")}
              </td>
            </tr>
            <tr>
              <th scope="row">{T("Проверка ответов (CNAME и IP)")}</th>
              <td>{yes(st().check_answers)}</td>
            </tr>
            <tr>
              <th scope="row">{T("Блокировать соединения по sniff-домену")}</th>
              <td>{yes(st().enforce_on_route)}</td>
            </tr>
            <tr>
              <th scope="row">{T("Хранение статистики")}</th>
              <td>{days()}</td>
            </tr>
            <tr>
              <th scope="row">{T("Каталог данных")}</th>
              <td class="wrap" id="ab-path">
                {st().stats_path || (
                  <>
                    {T("не задан")}
                    <span class="warn small ab-block">
                      {T(
                        "Списки скачиваются заново при каждом запуске: пока они не загружены, реклама проходит. Каталог задаёт adblock.stats.path.",
                      )}
                    </span>
                  </>
                )}
              </td>
            </tr>
            <tr>
              <th scope="row">{T("Журнал запросов")}</th>
              <td class="wrap">
                {counted(st().log_size, T("запись"), T("записи"), T("записей"))}
                {st().log_file ? " · " + st().log_file : ""}
              </td>
            </tr>
            <tr>
              <th scope="row">{T("Анонимизация клиентов")}</th>
              <td>{yes(st().anonymize_client)}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  );
}

const pauseButton = () => (matchMedia("(max-width:860px)").matches ? "#ab-pause-menu" : "#ab-pause");
// What stands in the top once the filter is on or started: the next reason has its own button.
const nextButton = () => pauseButton() + ",#ab-start-top,#ab-resume";
const TIMES: Array<[minutes: number, name: string]> = [
  [10, T("10 мин")],
  [60, T("1 ч")],
];
/** On a narrow screen both pauses stand behind one button. */
function PauseMenu(): JSX.Element {
  const [open, setOpen] = createSignal(false);
  let wrap!: HTMLSpanElement;
  const close = () => {
    setOpen(false);
    flush();
    wrap.querySelector("button")?.focus();
  };
  createEffect(open, (on) => {
    if (!on) {
      return;
    }
    wrap.querySelector<HTMLElement>(".menu-list button")?.focus();
    const away = (e: PointerEvent) => {
      if (!holds(wrap, e.target)) {
        setOpen(false);
      }
    };
    document.addEventListener("pointerdown", away);
    return () => document.removeEventListener("pointerdown", away);
  });
  const keys = (e: KeyboardEvent) => {
    if (e.key === "Escape" && open()) {
      e.preventDefault();
      e.stopPropagation();
      close();
    }
    if ((e.key !== "ArrowDown" && e.key !== "ArrowUp") || !open()) {
      return;
    }
    e.preventDefault();
    const items = [...wrap.querySelectorAll<HTMLElement>(".menu-list button")],
      i = placeOf(items, document.activeElement);
    items[(i + (e.key === "ArrowDown" ? 1 : items.length - 1)) % items.length].focus();
  };
  return (
    <span class="menu ab-narrow" ref={(el) => (wrap = el)} onKeyDown={keys}>
      <button
        type="button"
        id="ab-pause-menu"
        aria-haspopup="menu"
        aria-expanded={flag(open())}
        disabled={locked() || offline()}
        onClick={() => setOpen(!open())}
      >
        {T("Не фильтровать")} ▾
      </button>
      <Show when={open()}>
        <span class="menu-list" role="menu">
          <For each={TIMES}>
            {([minutes, name]) => (
              <button
                type="button"
                class="ghost"
                role="menuitem"
                data-pause-for={minutes}
                onClick={() => {
                  close();
                  void run(wrap.querySelector("button"), post("pause", { minutes }), { focus: "#ab-resume" });
                }}
              >
                {name}
              </button>
            )}
          </For>
        </span>
      </Show>
    </span>
  );
}
function Top(): JSX.Element {
  const s = () => sure(status());
  return (
    <Show when={status()} fallback={<span class="sp" />}>
      <span id="ab-status" class={["status", filterState(s()).kind]}>
        {filterState(s()).text}
      </span>
      <span class="muted small hide-narrow">
        {counted(s().lists.filter((l) => l.kind !== "rules").length, T("список"), T("списка"), T("списков"))} ·{" "}
        {counted(s().rules, T("правило"), T("правила"), T("правил"))} · {bytes(s().bytes)}
      </span>
      <span class="sp" />
      {!s().enabled ? (
        <Act id="ab-enable" class="primary" busy={T("Применяется…")} focus={nextButton()} run={persist}>
          {T("Включить в конфиге")}
        </Act>
      ) : s().stopped ? (
        <Act id="ab-start-top" class="primary" busy={T("Запускается…")} focus={nextButton()} run={post("stop", { stopped: false })}>
          {T("Запустить")}
        </Act>
      ) : s().paused_until ? (
        <Act id="ab-resume" class="primary" focus={pauseButton()} run={post("pause", { minutes: 0 })}>
          {T("Возобновить")}
        </Act>
      ) : (
        <>
          <span class="ab-wide inline">
            <Act id="ab-pause" focus="#ab-resume" run={post("pause", { minutes: 10 })}>
              {T("Не фильтровать 10 мин")}
            </Act>
            <Act id="ab-pause-60" focus="#ab-resume" label={T("Не фильтровать 1 ч")} run={post("pause", { minutes: 60 })}>
              {T("1 ч")}
            </Act>
          </span>
          <PauseMenu />
        </>
      )}
    </Show>
  );
}
function Waiting(): JSX.Element {
  const s = () => sure(status()),
    late = () => s().lists.filter((l) => l.enabled && !l.loaded);
  return (
    <Show when={s().active && late().length}>
      <div class="alert warn" id="ab-waiting">
        <div class="alert-text">
          <b>{T`Загружено ${s().loaded} из ${s().total} ${ofLists(s().total)}.`}</b> {T("Реклама из незагруженных пока проходит.")}
          <For each={late()} keyed={(l) => l.kind + l.name}>
            {(l) => (
              <div>
                {l().name}:{" "}
                {l().updating || !l().error ? (
                  T("загружается…")
                ) : (
                  <>
                    {fault(l().error ?? "")}
                    {l().next_try ? " · " + T`следующая попытка в ${clock(Number(l().next_try) * 1000)}` : ""}
                  </>
                )}
              </div>
            )}
          </For>
        </div>
        <button type="button" onClick={() => void setSub("lists")}>
          {T("К спискам")}
        </button>
      </div>
    </Show>
  );
}

function subKeys(e: KeyboardEvent) {
  const keys = VIEWS.map(([key]) => key),
    i = keys.indexOf(sub());
  const next =
    e.key === "Home"
      ? 0
      : e.key === "End"
        ? keys.length - 1
        : e.key === "ArrowLeft"
          ? (i + keys.length - 1) % keys.length
          : e.key === "ArrowRight"
            ? (i + 1) % keys.length
            : -1;
  if (next < 0) {
    return;
  }
  e.preventDefault();
  void setSub(keys[next]);
  document.getElementById("ab-tab-" + keys[next])?.focus();
}

const Wait = (): JSX.Element => (
  <p class="muted">{offline() ? T("Связи нет. Данные появятся сами, когда она вернётся.") : T("Загрузка…")}</p>
);
export function Adblock(): JSX.Element {
  createEffect(
    () => view.get(),
    (v) => {
      if (v === "adblock") {
        load(NEEDS[sub()].filter((n) => !paused.v || !HAVE[n]())).catch(sorry);
      }
    },
  );
  // On a phone the tabs scroll: the chosen one is brought into sight without moving the page.
  createEffect(
    () => [sub(), !!state(), view.get()] as const,
    () => {
      requestAnimationFrame(() => {
        const tab = document.getElementById("ab-tab-" + sub()),
          box = tab?.parentElement;
        if (!tab || !box?.checkVisibility()) {
          return;
        }
        const a = tab.getBoundingClientRect(),
          b = box.getBoundingClientRect();
        if (a.left < b.left || a.right > b.right) {
          box.scrollLeft += a.left < b.left ? a.left - b.left : a.right - b.right;
        }
      });
    },
  );
  // Another version runs, or the filter was stopped elsewhere: the page need not wait for its turn.
  createEffect(
    () => JSON.stringify([snap.get()?.revision, snap.get()?.adblock]),
    (now, was) => {
      if (now !== was && state() && !paused.v && !busy.v) {
        look();
      }
    },
  );
  onSettled(() => {
    // A list on its way is looked at more often than the rest.
    const id = setInterval(() => {
      // A new question would drop the answer a slow link still brings.
      if (view.v !== "adblock" || loading || paused.v || busy.v || document.visibilityState !== "visible") {
        return;
      }
      const soon = status()?.lists.some((l) => l.enabled && (l.updating || !l.loaded));
      if (performance.now() - loadedAt > (soon ? 1400 : 4900)) {
        load().catch(() => {});
      }
    }, 500);
    return () => clearInterval(id);
  });
  const ready = () => NEEDS[sub()].every((n) => HAVE[n]());
  return (
    <Page name="adblock" top={<Top />}>
      <Show when={state()} fallback={<Wait />}>
        <Show
          when={status()}
          fallback={
            <div class="card">
              <Empty
                path="adblock"
                example={EXAMPLE}
                needs={{ dns: DNS_EXAMPLE }}
                label={T("Добавить adblock в YAML")}
                why={
                  T("Adblock не даёт устройствам открывать рекламные и следящие домены. Сейчас он не настроен.") +
                  (snap.get()?.config.dns
                    ? ""
                    : " " + T("Он проверяет запросы DNS, поэтому в пример войдёт и раздел dns: поправьте в нём адреса."))
                }
              />
            </div>
          }
        >
          <Show when={unsaved()}>
            <div class="alert warn unsaved">
              <span>{T("Правка действует, но не записана в файл: перезапуск её отменит.")}</span>
              <Act onClick={saveToFile} busy={T("Сохраняется…")}>
                {T("Сохранить в файл")}
              </Act>
            </div>
          </Show>
          <Waiting />
          <div class="subtabs" role="tablist" aria-label="Adblock" onKeyDown={subKeys}>
            <For each={VIEWS}>
              {([key, name]) => (
                <button
                  type="button"
                  role="tab"
                  id={"ab-tab-" + key}
                  data-ab={key}
                  aria-controls="ab-panel"
                  aria-selected={flag(sub() === key)}
                  tabindex={sub() === key ? 0 : -1}
                  onClick={() => void setSub(key)}
                >
                  {name}
                </button>
              )}
            </For>
          </div>
          <div id="ab-panel" class="stack" role="tabpanel" aria-labelledby={"ab-tab-" + sub()}>
            <Show when={ready()} fallback={<Wait />}>
              {sub() === "stats" ? (
                <Stats />
              ) : sub() === "log" ? (
                <Log />
              ) : sub() === "lists" ? (
                <Lists />
              ) : sub() === "clients" ? (
                <Clients />
              ) : (
                <Settings />
              )}
            </Show>
          </div>
        </Show>
      </Show>
    </Page>
  );
}
