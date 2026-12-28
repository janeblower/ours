import { For, Show, createEffect, createMemo, createSignal, flush, onSettled } from "solid-js";
import { T, counted } from "./i18n.ts";
import { offline, snap, view, selectedConn, api, ask, run, toast } from "./store.ts";
import * as nav from "./nav.ts";
import { prefs } from "./persist.ts";
import { bytes, clock, duration, num, rate, visible, flag, closest, holds, list, readJson, sure } from "./util.ts";
import { Act, Copy, Empty, Fresh, Modal } from "./ui/kit.tsx";
import { CONTINUING, closeGraphPopover } from "./graph.ts";
import {
  CHANGED,
  traceDecision,
  traceGraphHtml,
  drawTraceGraph,
  traceClick,
  expandTrace,
  foldMisses,
  isExpanded,
  missed,
  ruleBoth,
  ruleName,
  ruleNow,
  ruleNumber,
  hostOf,
} from "./trace.ts";
import { openObject } from "./Graph.tsx";
import { Page, PauseButton, DemoChip, tab } from "./App.tsx";
import { openAdd } from "./Add.tsx";
import { eventFilter } from "./Events.tsx";
import { startOn, steady, toStart } from "./steady.ts";
import type { JSX } from "@solidjs/web";
import type { Blame, Connection, Snapshot } from "./types.ts";

const PAGE = 200;
// The tracker's states and reasons; an error is the server's own text.
const STATES: Record<string, string> = {
  routing: T("выбор маршрута"),
  dialing: T("соединение с выходом"),
  active: T("активно"),
  closed: T("завершено"),
  rejected: T("отклонено"),
  failed: T("не удалось соединиться"),
  error: T("ошибка"),
};
const REASONS: Record<string, string> = {
  dashboard: T("закрыто из панели"),
  reload: T("закрыто при смене конфига"),
  "no counters": T("без счётчиков HTTP-прокси"),
};
const stateText = (c: Connection) => (c.state === "closed" && REASONS[c.reason]) || STATES[c.state] || c.state;
const routeText = (c: Connection) =>
  visible(c.chain.join(" → ")) ||
  (c.state === "rejected" ? T("Отклонено") : c.state === "failed" ? T("Нет соединения с выходом") : c.closed ? "—" : T("Выбор маршрута…"));
const failed = (c: Connection) => ["rejected", "failed", "error"].includes(c.state);
const clientOf = (c: Connection) => c.user || hostOf(c.source || "");

// What went wrong and who said no: a rule, a server, a site, DNS or a group. A warning is not an error:
// the site itself may have closed the connection.
const WHY: Array<[pattern: RegExp, text: string]> = [
  [/timed out|timeout after/i, T("время ожидания вышло")],
  [/connection refused/i, T("в соединении отказано")],
  [/broken pipe|connection reset/i, T("соединение оборвано")],
];
const why = (text: string) => WHY.find(([p]) => p.test(text))?.[1] ?? text;
const METHODS: Record<string, string> = { drop: T(" · без ответа"), reply: T(" · с ответом") };
const LONG_DIAL = 5000;
type Trouble = { text: string; raw?: string; bad?: boolean };
const troubles = new WeakMap<Connection, Trouble | null>();
function trouble(c: Connection): Trouble | null {
  const known = troubles.get(c);
  if (known !== undefined) {
    return known;
  }
  const found = findTrouble(c);
  troubles.set(c, found);
  return found;
}
function findTrouble(c: Connection): Trouble | null {
  const b: Blame = c.blame || {},
    bad = (text: string, raw?: string) => ({ text: visible(text), raw: raw && visible(raw), bad: true });
  if (c.state === "rejected" || b.by === "rule") {
    const d = traceDecision(c);
    if (c.reason === "its user is gone") {
      return bad(T("Отклонено: клиент отключён или удалён"));
    }
    if (b.by === "adblock") {
      return bad(T`Отклонено Adblock: ${b.rule}`);
    }
    if (b.by === "rule" && b.index === null) {
      return bad(T("Отклонено маршрутом по умолчанию (route.final)"));
    }
    return bad(
      d
        ? T`Отклонено правилом ${ruleName(d)}: ${d.rule || T("Любое соединение")}` + (METHODS[c.reason] || "")
        : T("Отклонено до правил: этот адрес FakeIP никому не выдавали"),
    );
  }
  if (failed(c)) {
    return bad(
      b.by === "dns"
        ? T`DNS: ${b.upstream} не ответил на запрос ${c.domain || c.queries?.[0]}`
        : /NXDOMAIN/.test(c.reason)
          ? T`DNS: имени ${c.domain} не существует`
          : b.by === "group"
            ? T`Группа ${b.tag}: нет рабочих участников`
            : b.by === "site" || b.tag === "direct"
              ? T`Сайт ${b.address || c.destination}: ${why(c.reason)}`
              : b.by === "server"
                ? b.address
                  ? T`Сервер ${b.address} (${b.tag}): ${why(c.reason)}`
                  : T`Выход ${b.tag}: ${why(c.reason)}`
                : why(c.reason) || STATES[c.state],
      c.reason,
    );
  }
  if (c.warning === "key") {
    return { text: b.address ? T`Сервер ${b.address} закрыл соединение; проверьте ключ` : T("Сервер закрыл соединение; проверьте ключ") };
  }
  if (c.state === "dialing" && c.elapsed_ms > LONG_DIAL) {
    return { text: T`Ждёт выход ${duration(c.elapsed_ms)}` };
  }
  return null;
}

const index = new WeakMap<Connection, string>();
function text(c: Connection) {
  let t = index.get(c);
  if (t === undefined) {
    const d = traceDecision(c),
      all = [
        c.id,
        "#" + c.id,
        c.destination,
        c.domain,
        c.user,
        c.source,
        c.original,
        c.fake,
        c.reverse,
        ...(c.resolved || []),
        ...(c.queries || []),
        c.inbound,
        c.network,
        c.protocol,
        stateText(c),
        trouble(c)?.text,
        trouble(c)?.raw,
        ...c.chain,
        d ? `rule[${d.index}] ${d.rule} ${d.action}` : "",
      ]
        .filter(Boolean)
        .join("\n");
    t = (all + "\n" + visible(all)).toLowerCase();
    index.set(c, t);
  }
  return t;
}
const words = (text: string) => text.toLowerCase().split(/\s+/).filter(Boolean);
const matches = (c: Connection, list: Array<string>) => list.every((w) => text(c).includes(w));

type SortKey = "destination" | "route" | "traffic" | "total" | "time";
type Sort = { key: SortKey | ""; dir: 1 | -1 };
// Live connections are compared by when they began, so neighbours do not trade places between polls.
const KEYS: Record<SortKey, (c: Connection, now: number) => string | number> = {
  destination: (c) => c.destination,
  route: (c) => c.chain.join(" → "),
  traffic: (c) => (c.up_rate || 0) + (c.down_rate || 0),
  total: (c) => c.up + c.down,
  time: (c, now) => (c.closed ? c.elapsed_ms : now - c.started_ms),
};
const SORTS: Record<string, [key: SortKey | "", dir: 1 | -1, name: string]> = {
  new: ["", 1, T("новые")],
  fast: ["traffic", -1, T("быстрые")],
  total: ["total", -1, T("больше трафика")],
  long: ["time", -1, T("долгие")],
  name: ["destination", 1, T("по имени")],
};
function sorted(list: Array<Connection>, { key, dir }: Sort) {
  if (!key) {
    return list;
  }
  const now = Date.now();
  return list
    .map((c) => ({ by: KEYS[key](c, now), c }))
    .sort(
      (a, b) =>
        (typeof a.by === "string" ? a.by.localeCompare(String(b.by)) : a.by - Number(b.by)) * dir || Number(b.c.id) - Number(a.c.id),
    )
    .map((x) => x.c);
}

const MODES: Array<[mode: string, name: string, test: (c: Connection) => boolean]> = [
  ["all", T("Все"), () => true],
  ["live", T("Активные"), (c) => !c.closed],
  ["closed", T("Завершённые"), (c) => c.closed],
  ["failed", T("С ошибкой"), (c) => !!trouble(c)],
];
// Which connections a link was about, until they are here; see `reveal`.
let pending: ((c: Connection) => boolean) | null = null;
const [connFilter, setFilter] = createSignal("", { ownedWrite: true });
export const [connMode, setMode] = createSignal("all", { ownedWrite: true });
export { connFilter };
export function setConnFilter(text: string): void {
  pending = null;
  setFilter(text);
  flush();
  nav.moved();
}
export function setConnMode(mode: string): void {
  pending = null;
  setMode(mode);
  flush();
  nav.moved();
}
nav.place("connections", {
  read: () => ({ params: { q: connFilter(), ...linked()?.about, state: connMode() === "all" ? "" : connMode() } }),
  write: (p) => {
    pending = null;
    setFilter(p.params.get("q") || "");
    setMode(MODES.some(([k]) => k === p.params.get("state")) ? (p.params.get("state") ?? "") : "all");
    link(Object.fromEntries(ABOUT.map((k) => [k, p.params.get(k)])));
    flush();
    reveal();
    flush();
  },
});

// What the filter menu hides, by `group:value`, and the groups where only some values are left.
// DNS queries say little of where traffic goes, and there are many of them.
const FILTERS = "dashboard-connection-filters";
type FilterSet = { off: Array<string>; only: Record<string, Array<string>>; about?: Record<string, string> };
type Names = Partial<Record<(typeof ABOUT)[number], string | null>>;
const DEFAULTS: FilterSet = { off: ["protocol:dns"], only: {} };
type FilterGroup = [key: string, title: string, get: (c: Connection) => Array<string>];
const GROUPS: Array<FilterGroup> = [
  ["client", T("Клиент"), (c) => [clientOf(c)]],
  ["outbound", T("Выход"), (c) => (c.chain.length ? c.chain : [""])],
  ["inbound", T("Вход"), (c) => [c.inbound || ""]],
  ["network", T("Сеть"), (c) => [c.network || ""]],
  ["protocol", T("Протокол"), (c) => [c.protocol || ""]],
];
const [kept, keepFilters] = createSignal(
  ((): FilterSet => {
    try {
      const f = readJson<FilterSet>(prefs.get(FILTERS) ?? "");
      return {
        off: f.off.filter((k) => typeof k === "string"),
        only: Object.fromEntries(Object.entries(f.only || {}).filter(([, v]) => Array.isArray(v) && v.length)),
      };
    } catch {
      return DEFAULTS;
    }
  })(),
);
// A link shows what it is about past the filters that hide it, for this look only: the kept ones do not change.
const [linked, setLinked] = createSignal<FilterSet | null>(null, { ownedWrite: true });
const filters = () => linked() || kept();
function setFilters(f: FilterSet) {
  pending = null;
  setLinked(null);
  keepFilters({ off: f.off, only: f.only });
  prefs.set(FILTERS, JSON.stringify({ off: f.off, only: f.only }));
  flush();
  nav.moved();
}
// A client, an outbound and an inbound are matched by their whole name: `alice` is not `alice-laptop`.
const ABOUT = ["client", "outbound", "inbound"] as const;
function link(names: Names) {
  const about: Record<string, string> = Object.fromEntries(ABOUT.flatMap((k) => (names[k] ? [[k, names[k]]] : []))),
    all = Object.entries(about);
  if (!all.length) {
    setLinked(null);
    return;
  }
  // A device that has a name only in the Adblock settings is known here by its address.
  const device = about.client && snap.v?.view.sections?.adblock?.clients?.[about.client]?.match?.source;
  if (device) {
    about.client = list(device)[0].replace(/\/\d+$/, "");
  }
  const f = kept(),
    exact = Object.fromEntries(Object.entries(about).map(([k, v]) => [k, [v]]));
  setLinked({ off: f.off, only: { ...f.only, ...exact }, about });
  pending = (c) => !hiddenBy({ off: [], only: exact }, c);
}
const valueText = (group: string, v: string) =>
  v ? (group === "network" || group === "protocol" ? v.toUpperCase() : visible(v)) : group === "protocol" ? T("Не определён") : "—";
const hiddenIn = (f: FilterSet, [k, , get]: FilterGroup, c: Connection) =>
  f.only[k] ? !get(c).some((v) => f.only[k].includes(v)) : get(c).some((v) => f.off.includes(k + ":" + v));
const hiddenBy = (f: FilterSet, c: Connection) => GROUPS.some((g) => hiddenIn(f, g, c));
const isDefault = (f: FilterSet) => !Object.keys(f.only).length && f.off.join() === DEFAULTS.off.join();
const without = (o: FilterSet["only"], k: string) => Object.fromEntries(Object.entries(o).filter(([x]) => x !== k));
const shows = (f: FilterSet, k: string, v: string) => (f.only[k] ? f.only[k].includes(v) : !f.off.includes(k + ":" + v));
const toggled = (list: Array<string>, v: string) => (list.includes(v) ? list.filter((x) => x !== v) : [...list, v]);
function flip(k: string, v: string) {
  const f = filters();
  if (!f.only[k]) {
    setFilters({ ...f, off: toggled(f.off, k + ":" + v) });
    return;
  }
  const rest = toggled(f.only[k], v);
  setFilters({ ...f, only: rest.length ? { ...f.only, [k]: rest } : without(f.only, k) });
}
const isOnly = (f: FilterSet, k: string, v: string) => f.only[k]?.length === 1 && f.only[k][0] === v;
const only = (k: string, v: string) => {
  const f = filters();
  setFilters({ ...f, only: isOnly(f, k, v) ? without(f.only, k) : { ...f.only, [k]: [v] } });
};
const resetFilters = () => setFilters(DEFAULTS);
function chips() {
  const f = filters(),
    out: Array<[text: string, drop: () => void]> = [];
  for (const [k, title] of GROUPS) {
    if (f.only[k]) {
      out.push([`${title}: ${f.only[k].map((v) => valueText(k, v)).join(", ")}`, () => setFilters({ ...f, only: without(f.only, k) })]);
      continue;
    }
    for (const key of f.off) {
      if (key.startsWith(k + ":")) {
        out.push([T`${title}: без ${valueText(k, key.slice(k.length + 1))}`, () => flip(k, key.slice(k.length + 1))]);
      }
    }
  }
  return out;
}
const Cross = (): JSX.Element => (
  <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
    <path d="M6 6l12 12M18 6L6 18" />
  </svg>
);

function LinkChip(): JSX.Element {
  const back = () => {
    const c = snap.v?.connections.find((c) => c.id === selectedConn.v);
    if (c && hiddenBy(kept(), c)) {
      selectedConn.set(null);
    }
    setLinked(null);
    flush();
    nav.moved();
    document.getElementById("connection-filters")?.focus();
  };
  return (
    <Show when={linked()}>
      <span class="status warn link-chip">
        {T("Показано по ссылке")} ·{" "}
        <button type="button" class="link" onClick={back}>
          {T("вернуть фильтры")}
        </button>
      </span>
    </Show>
  );
}
// What is shown and why: the count, the filters, and closing what they left.
function FilterChips(props: { children: JSX.Element; close: JSX.Element }): JSX.Element {
  return (
    <div class="fchips" id="filter-chips">
      {props.children}
      <LinkChip />
      <For each={chips()} keyed={(x) => x[0]}>
        {(chip) => (
          <button
            type="button"
            class="fchip"
            aria-label={T`Убрать фильтр ${chip()[0]}`}
            onClick={() => {
              chip()[1]();
              flush();
              sure(document.getElementById("connection-filters")).focus();
            }}
          >
            <span>{chip()[0]}</span>
            <Cross />
          </button>
        )}
      </For>
      <Show when={!linked() && !isDefault(kept())}>
        <button
          type="button"
          class="link"
          id="filter-reset"
          onClick={() => {
            resetFilters();
            flush();
            sure(document.getElementById("connection-filters")).focus();
          }}
        >
          {T("Сбросить")}
        </button>
      </Show>
      {props.close}
    </div>
  );
}

type GroupValues = { k: string; title: string; items: Array<{ v: string; n: number }> };
function Filters(props: { base: () => Array<Connection> }): JSX.Element {
  const [open, setOpen] = createSignal(false);
  let wrap!: HTMLDivElement, button!: HTMLButtonElement;
  const close = () => {
    setOpen(false);
    button.focus();
  };
  createEffect(open, (on) => {
    if (!on) {
      return;
    }
    wrap.querySelector<HTMLElement>(".fmenu input")?.focus();
    // Also when the focus is on nothing, as after a press on a title in the menu.
    const keys = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !e.defaultPrevented) {
        e.preventDefault();
        close();
      }
    };
    document.addEventListener("keydown", keys);
    return () => document.removeEventListener("keydown", keys);
  });
  // Counts are of what the state switch and the search leave, so a value is counted while hidden.
  // While the menu is open its values keep their places: only the numbers change.
  const groups = createMemo<Array<GroupValues>>((prev) => {
    const base = props.base(),
      f = filters(),
      still = open();
    return GROUPS.map(([k, title, get], i) => {
      const counts = new Map<string, number>(still && prev ? prev[i].items.map((x) => [x.v, 0]) : []);
      for (const c of base) {
        for (const v of get(c)) {
          counts.set(v, (counts.get(v) || 0) + 1);
        }
      }
      for (const v of [...(f.only[k] || []), ...f.off.filter((key) => key.startsWith(k + ":")).map((key) => key.slice(k.length + 1))]) {
        counts.set(v, counts.get(v) || 0);
      }
      const items = [...counts].map(([v, n]) => ({ v, n }));
      return { k, title, items: still && prev ? items : items.sort((a, b) => b.n - a.n || a.v.localeCompare(b.v)) };
    });
  });
  return (
    <div
      class="fwrap"
      ref={(el) => (wrap = el)}
      onFocusOut={(e) => {
        if (e.relatedTarget && !holds(wrap, e.relatedTarget)) {
          setOpen(false);
        }
      }}
    >
      <button
        type="button"
        id="connection-filters"
        ref={(el) => (button = el)}
        class="tbtn"
        aria-haspopup="dialog"
        aria-expanded={flag(open())}
        aria-pressed={flag(!!chips().length)}
        onClick={() => setOpen(!open())}
      >
        <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M4 6h16M7 12h10M10 18h4" />
        </svg>
        {T("Фильтры")}
        <Show when={chips().length}>
          <span class="badge">{chips().length}</span>
        </Show>
      </button>
      <Show when={open()}>
        <div class="fbackdrop" onClick={close} />
        <div class="card fmenu" id="filter-menu" role="dialog" aria-label={T("Фильтры соединений")}>
          <For each={groups()} keyed={(g) => g.k}>
            {(g) => (
              <fieldset data-group={g().k}>
                <legend>{g().title}</legend>
                <div class="fvalues">
                  <For each={g().items} keyed={(x) => x.v}>
                    {(x) => {
                      const k = g().k,
                        v = x().v;
                      return (
                        <div class="fvalue">
                          <label class="chk">
                            <input type="checkbox" data-value={v} checked={shows(filters(), k, v)} onChange={() => flip(k, v)} />
                            <span class="ell" title={valueText(k, v)}>
                              {valueText(k, v)}
                            </span>
                            <span class="mono n">{num(x().n)}</span>
                          </label>
                          <button
                            type="button"
                            class="link"
                            data-only={v}
                            aria-pressed={flag(isOnly(filters(), k, v))}
                            aria-label={T`Только ${valueText(k, v)}`}
                            onClick={() => only(k, v)}
                          >
                            {T("только")}
                          </button>
                        </div>
                      );
                    }}
                  </For>
                </div>
              </fieldset>
            )}
          </For>
          <div class="actions">
            <button type="button" onClick={resetFilters}>
              {T("Сбросить")}
            </button>
            <button type="button" class="primary" onClick={close}>
              {T("Готово")}
            </button>
          </div>
        </div>
      </Show>
    </div>
  );
}

// The details panel can be hidden from the toolbar; the table then takes its width.
const [details, setDetails] = createSignal(true);
// Narrower than this there is no room beside the list: the details lie over it.
const NARROW = matchMedia("(max-width:1100px)");
const [narrow, setNarrow] = createSignal(NARROW.matches);
NARROW.addEventListener("change", (e) => setNarrow(e.matches));
const rowOf = (id: string | null | undefined) => `[data-detail="${CSS.escape(String(id))}"]`;
/** Closes the details; the focus goes back to the row they were opened from. */
function dismiss() {
  const row = document.querySelector<HTMLElement>(rowOf(selectedConn.v));
  // The focus first: a list with neither focus nor pointer in it takes its new rows and moves.
  row?.focus({ preventScroll: true });
  selectedConn.set(null);
  flush();
  row?.scrollIntoView({ block: "nearest" });
}
const focusTitle = () =>
  requestAnimationFrame(() => {
    const title = document.querySelector<HTMLElement>("#connection-detail h3");
    if (!title) {
      return;
    }
    title.tabIndex = -1;
    title.focus({ preventScroll: true });
  });
const Rates = (props: { c: Connection }): JSX.Element => (
  <>
    <span class="num">↓ {rate(props.c.down_rate)}</span> <span class="num">↑ {rate(props.c.up_rate)}</span>
  </>
);

function Detail(props: { c: Connection }): JSX.Element {
  const c = () => props.c,
    fault = () => trouble(c());
  const decided = () => traceDecision(c());
  let trace!: HTMLOListElement;
  const rows = createMemo(() => foldMisses(c().trace || [], isExpanded(c())));
  const expand = () => {
    expandTrace(c().id);
    flush();
    trace.focus({ preventScroll: true });
  };
  const revision = () => String(sure(snap.get()).revision).split("-")[0];
  const findRule = () => {
    const d = decided(),
      id = d ? ruleNow(c(), d) : "route.final";
    if (id) {
      openObject(id);
    } else {
      toast(CHANGED, true);
    }
  };
  const close = async () => {
    const id = c().id;
    await api("close", { id }, { check: closed([id]) });
    toast(T("Соединение закрыто"));
  };
  return (
    <>
      <Show when={narrow()}>
        <div class="tracecard">
          <TraceGraph c={c()} />
        </div>
      </Show>
      <dl>
        <Show when={c().user}>
          <dt>{T("Клиент")}</dt>
          <dd>
            <b>{visible(c().user)}</b>
          </dd>
        </Show>
        <dt>{T("Маршрут")}</dt>
        <dd>
          <b>{routeText(c())}</b>
        </dd>
        <Show when={fault()}>
          {(f) => (
            <>
              <dt>{f().bad ? T("Причина") : T("Внимание")}</dt>
              <dd>
                <span class={f().bad ? "bad" : "warn"}>{f().text}</span>
                <Show when={f().raw && f().raw !== f().text}>
                  <code class="raw">{f().raw}</code>
                </Show>{" "}
                <Copy text={[f().text, f().raw].filter(Boolean).join("\n")} label={T("Копировать причину")} />
              </dd>
            </>
          )}
        </Show>
        <dt>{T("Вход")}</dt>
        <dd>
          {c().inbound || "—"}{" "}
          <span class="tag">
            {c().network} · {c().protocol || "—"}
          </span>
        </dd>
        <dt>{T("Источник")}</dt>
        <dd>
          <span class="mono">{c().source || "—"}</span>{" "}
          <Show when={c().source}>
            <Copy text={c().source} label={T("Копировать источник")} />
          </Show>
        </dd>
        <Show when={c().original && c().original !== c().destination}>
          <dt>{T("Исходный адрес")}</dt>
          <dd class="mono">{visible(c().original)}</dd>
        </Show>
        <Show when={c().domain || c().resolved?.length}>
          <dt>DNS / sniff</dt>
          <dd>{visible([...(c().resolved || []), c().domain].filter(Boolean).join(", "))}</dd>
        </Show>
        <Show when={c().queries?.length}>
          <dt>{T("Запросы")}</dt>
          <dd>{visible(c().queries?.join(", "))}</dd>
        </Show>
        <dt>{T("Состояние")}</dt>
        <dd>{stateText(c())}</dd>
        <dt>{T("Трафик")}</dt>
        <dd>
          <Show when={!c().closed}>
            <Rates c={c()} />
            <br />
          </Show>
          {T("всего")} <span class="num">↓ {bytes(c().down)}</span> · <span class="num">↑ {bytes(c().up)}</span>
        </dd>
        <dt>{T("Начало")}</dt>
        <dd>
          {c().started_ms ? clock(c().started_ms) + " · " : ""}
          {duration(c().elapsed_ms)}
        </dd>
        <Show when={c().revision !== undefined}>
          <dt>{T("Ревизия")}</dt>
          <dd>
            {c().revision}
            <Show when={String(c().revision) !== revision()}>
              {" "}
              <span class="muted">{T`сейчас ${revision()}`}</span>
            </Show>
          </dd>
        </Show>
        <dt>ID</dt>
        <dd class="mono">{c().id}</dd>
      </dl>
      <h4>
        {c().synthetic ? T("Правила · симуляция explain") : T("Правила")}
        <Show when={c().trace_truncated}>
          {" "}
          <span class="muted">· {T("сокращено")}</span>
        </Show>
      </h4>
      <Show when={decided()}>
        {(d) => (
          <p class="muted small rule-both">
            {T("Решило правило")} {ruleBoth(d())}
          </p>
        )}
      </Show>
      <ol class="trace" tabindex="-1" ref={(el) => (trace = el)}>
        <For each={rows()}>
          {(r) =>
            "skip" in r ? (
              <li class="miss">
                <i>
                  {ruleNumber(r.skip[0])}–{ruleNumber(sure(r.skip.at(-1)))}
                </i>
                <span>
                  {missed(r.skip.length)} ·{" "}
                  <button type="button" class="link" onClick={expand}>
                    {T("показать")}
                  </button>
                </span>
              </li>
            ) : (
              <li class={[r.matched ? "hit" : "miss", { decision: r === decided() }]} title={ruleBoth(r) + "\n" + visible(r.why)}>
                <i>{ruleNumber(r)}</i>
                <span class="ell">{visible(r.rule) || T("Любое соединение")}</span>
                <span class="pill">{r.matched ? (CONTINUING.route.includes(r.action) ? r.action + " ↓" : r.action) : T("не совпало")}</span>
              </li>
            )
          }
        </For>
        <Show when={!decided() && c().chain.length}>
          <li class="hit decision">
            <i>∗</i>
            <span class="ell">{T("final — правила не совпали")}</span>
            <span class="pill">{visible(c().chain[0])}</span>
          </li>
        </Show>
      </ol>
      <div class="actions">
        <button type="button" id="find-rule" onClick={findRule}>
          {T("В конфиге")}
        </button>
        <span class="sp" />
        <Show when={!c().closed && !c().synthetic}>
          <Act
            attrs={{ "data-close": c().id }}
            class="danger"
            busy={T("Закрывается…")}
            focus={narrow() ? ".modal .x" : rowOf(c().id)}
            run={close}
          >
            {T("Закрыть соединение")}
          </Act>
        </Show>
        <Show when={fault()}>
          <button type="button" class="link" data-events={c().id} onClick={() => eventFilter(c().id)}>
            {T("события")}
          </button>
        </Show>
      </div>
    </>
  );
}
const closed = (ids: Array<string>) => (s: Snapshot) => !s.connections.some((c) => !c.closed && ids.includes(c.id));
const CopyAddress = (props: { c: Connection }): JSX.Element => <Copy text={props.c.destination} label={T("Копировать адрес")} />;
const Gone = (): JSX.Element => <p>{T("Соединение вытеснено из ограниченной истории.")}</p>;

function Panel(props: { c: Connection | null }): JSX.Element {
  const host = () => hostOf(props.c?.destination ?? "");
  return (
    <div
      class="card drawer"
      id="connection-detail"
      onKeyDown={(e) => {
        if (e.key === "Escape" && !e.defaultPrevented) {
          e.preventDefault();
          dismiss();
        }
      }}
    >
      <header>
        <h3 class="ell" tabindex="-1" title={visible(props.c?.destination)}>
          {host() ? visible(host()) : T("Соединение")}
          <wbr />
          {props.c?.destination.slice(host().length)}
        </h3>
        <Show when={props.c}>{(c) => <CopyAddress c={c()} />}</Show>
        <span class="sp" />
        <button type="button" class="x" aria-label={T("Закрыть панель")} onClick={dismiss}>
          ✕
        </button>
      </header>
      <div class="pad">
        <Show when={props.c} fallback={<Gone />}>
          {(c) => <Detail c={c()} />}
        </Show>
      </div>
    </div>
  );
}
function Sheet(props: { c: Connection | null }): JSX.Element {
  onSettled(() => {
    focusTitle();
  });
  return (
    <Modal
      side
      id="connection-detail"
      class="conn-sheet"
      title={props.c ? visible(props.c.destination) : T("Соединение")}
      head={<Show when={props.c}>{(c) => <CopyAddress c={c()} />}</Show>}
      returnTo={rowOf(selectedConn.v)}
      onClose={dismiss}
    >
      <div>
        <span autofocus tabindex="-1" />
        <LinkChip />
        <Show when={props.c} fallback={<Gone />}>
          {(c) => <Detail c={c()} />}
        </Show>
      </div>
    </Modal>
  );
}

// Polling replaces the connection every 2 s; an unchanged trace keeps its DOM, popover included.
// A trace wider than the table is dragged sideways, as the config graph is.
function TraceGraph(props: { c: Connection }): JSX.Element {
  let root: HTMLDivElement | undefined,
    x = 0,
    drag: { id: number; start: number; x: number } | null = null,
    moved = false;
  const html = createMemo(() => traceGraphHtml(props.c));
  const place = () => {
    const box = root?.querySelector(".tscroll"),
      g = box?.querySelector<HTMLElement>(".tgraph");
    if (!box || !g) {
      return;
    }
    x = Math.min(0, Math.max(x, box.clientWidth - g.scrollWidth));
    g.style.transform = `translateX(${x}px)`;
    box.classList.toggle("pannable", g.scrollWidth > box.clientWidth + 1);
  };
  createEffect(
    () => html(),
    () => {
      drawTraceGraph(root);
      place();
    },
  );
  onSettled(() => {
    const watch = new ResizeObserver(place);
    watch.observe(sure(root));
    return () => watch.disconnect();
  });
  const down = (e: PointerEvent) => {
    moved = false;
    if (e.button !== 0 || closest(e, ".gpop")) {
      return;
    }
    drag = { id: e.pointerId, start: e.clientX, x };
  };
  const move = (e: PointerEvent) => {
    if (!drag || e.pointerId !== drag.id) {
      return;
    }
    const dx = e.clientX - drag.start;
    if (!moved && Math.abs(dx) < 5) {
      return;
    }
    if (!moved) {
      moved = true;
      root?.setPointerCapture(e.pointerId);
    }
    x = drag.x + dx;
    place();
  };
  // A node or a card that took the focus out of sight is brought into it.
  const show = (e: FocusEvent) => {
    if (drag || !root || !(e.target instanceof Element) || e.target === root) {
      return;
    }
    const box = sure(root.querySelector(".tscroll")),
      b = box.getBoundingClientRect(),
      t = (closest(e, ".gpop") || e.target).getBoundingClientRect();
    box.scrollLeft = 0;
    x += t.left < b.left ? b.left - t.left + 16 : t.right > b.right ? Math.max(b.right - t.right - 16, b.left - t.left + 16) : 0;
    place();
  };
  const keys = (e: KeyboardEvent) => {
    const pop = root?.querySelector(".gpop:not([hidden])");
    if (e.key === "Escape" && pop) {
      e.preventDefault();
      e.stopPropagation();
      const node = root?.querySelector<HTMLElement>(".open");
      closeGraphPopover();
      node?.focus();
      return;
    }
    if (e.target instanceof HTMLElement && e.target.matches("[data-cfg],[data-expand]") && (e.key === "Enter" || e.key === " ")) {
      e.preventDefault();
      e.target.click();
      return;
    }
    if (e.target !== root || !["ArrowLeft", "ArrowRight"].includes(e.key)) {
      return;
    }
    e.preventDefault();
    x += e.key === "ArrowLeft" ? 48 : -48;
    place();
  };
  const click = (e: MouseEvent) => {
    if (moved) {
      moved = false;
      return;
    }
    const more = closest(e, "[data-expand]");
    if (more) {
      expandTrace(more.dataset.expand ?? "");
      flush();
      root?.focus({ preventScroll: true });
      return;
    }
    traceClick(e);
  };
  return (
    <div
      class="tracebox"
      ref={(el) => (root = el)}
      tabindex="0"
      role="region"
      aria-label={T("Граф трассы. Стрелки влево и вправо сдвигают граф.")}
      innerHTML={html()}
      onFocusIn={show}
      onPointerDown={down}
      onPointerMove={move}
      onPointerUp={() => {
        drag = null;
      }}
      onPointerCancel={() => {
        drag = null;
      }}
      onKeyDown={keys}
      onClick={click}
    />
  );
}
const TraceRow = (props: { c: Connection }): JSX.Element => (
  <tr
    class="trace-row"
    id="connection-trace"
    onKeyDown={(e) => {
      if (e.key === "Escape" && !e.defaultPrevented) {
        e.preventDefault();
        dismiss();
      }
    }}
  >
    <td colspan="4">
      <TraceGraph c={props.c} />
    </td>
  </tr>
);

// Before any connection there is only where to connect to; a list the filters emptied says so.
function None(): JSX.Element {
  const s = () => sure(snap.get());
  const ways = () =>
    s()
      .config.inbounds.filter((i) => i.listen && i.tag !== "dns")
      .map((i) => `${i.tag} — ${i.type} ${i.listen}:${i.listen_port}`);
  const reset = () => {
    setConnFilter("");
    setConnMode("all");
    setFilters(s().connections.every((c) => hiddenBy(DEFAULTS, c)) ? { off: [], only: {} } : DEFAULTS);
    flush();
    document.getElementById("filter")?.focus();
  };
  return (
    <Show
      when={s().loaded?.connections}
      fallback={<p class="empty">{offline() ? T("Связи нет. Данные появятся сами, когда она вернётся.") : T("Загрузка…")}</p>}
    >
      <Show
        when={!s().connections.length}
        fallback={
          <div class="empty">
            <p>{T("По этому фильтру соединений нет.")}</p>
            <div class="actions">
              <button type="button" id="none-reset" onClick={reset}>
                {T("Сбросить")}
              </button>
            </div>
          </div>
        }
      >
        <Empty
          why={
            <>
              {T("Соединений ещё не было. Они появятся, как только устройство подключится к одному из входов:")}
              <For each={ways()}>
                {(w) => (
                  <>
                    <br />
                    <code>{w}</code>
                  </>
                )}
              </For>
            </>
          }
        >
          <button type="button" onClick={() => void openAdd("inbound")}>
            {T("Добавить вход")}
          </button>
        </Empty>
      </Show>
    </Show>
  );
}

const [sort, setSort] = createSignal<Sort>({ key: "", dir: 1 });
// The name of the order in the list «Сначала», or nothing for one that only a column header gives.
const sortName = () => {
  const { key, dir } = sort();
  return Object.keys(SORTS).find((k) => SORTS[k][0] === key && SORTS[k][1] === dir) || "";
};

export function Connections(): JSX.Element {
  const [limit, setLimit] = createSignal(PAGE, { ownedWrite: true });
  let box!: HTMLDivElement, body: HTMLTableSectionElement | undefined, slot: HTMLDivElement | undefined;
  const base = createMemo(() => {
    if (view.get() !== "connections") {
      return [];
    }
    const list = words(connFilter()),
      [, , test] = sure(MODES.find(([k]) => k === connMode()));
    return sure(snap.get()).connections.filter((c) => test(c) && matches(c, list));
  });
  const asked = createMemo(() => JSON.stringify([words(connFilter()), connMode(), filters(), sort()]));
  // The last known state of the selected connection outlives its place in the history.
  const selected = createMemo<Connection | null>((prev) => {
    const id = selectedConn.get();
    return (id && (snap.get()?.connections.find((c) => c.id === id) || (prev?.id === id && prev.closed ? prev : null))) || null;
  });
  // The selected connection stands first, and stays when it alone stopped matching, as one that has just closed.
  const rows = createMemo<{ key: string; list: Array<Connection> }>((prev) => {
    const f = filters(),
      key = asked(),
      s = selected(),
      on = view.get() === "connections";
    const list = sorted(
      base().filter((c) => !hiddenBy(f, c)),
      sort(),
    );
    const stays = on && !!s && (list.some((c) => c.id === s.id) || (prev?.key === key && prev.list.some((c) => c.id === s.id)));
    return { key, list: stays && s ? [s, ...list.filter((c) => c.id !== s.id)] : list };
  });
  const { list, fresh, take } = steady({
    rows: () => rows().list,
    by: asked,
    boxes: () => [body, slot, document.getElementById("connection-detail")],
    find: () => new Map(sure(snap.get()).connections.map((c) => [c.id, c])),
  });
  const shown = createMemo(() => list().slice(0, limit()));
  const open = createMemo(() =>
    shown()
      .filter((c) => !c.closed && !c.synthetic)
      .map((c) => c.id),
  );
  const narrowed = () =>
    !!words(connFilter()).length || !!Object.keys(filters().only).length || filters().off.some((k) => !DEFAULTS.off.includes(k));
  createEffect(() => snap.get(), reveal);
  createEffect(
    () => view.get(),
    (v) => {
      if (v !== "connections") {
        pending = null;
        setLinked(null);
      }
    },
  );
  startOn(asked, () => box);
  createEffect(asked, () => {
    setLimit(PAGE);
  });
  const by = (key: SortKey) => () =>
    setSort((s): Sort => ({ key, dir: s.key === key ? (s.dir === 1 ? -1 : 1) : key === "destination" || key === "route" ? 1 : -1 }));
  const aria = (key: SortKey) => (sort().key === key ? (sort().dir > 0 ? "ascending" : "descending") : undefined);
  const Th = (props: { k: SortKey; class?: string; children: JSX.Element }): JSX.Element => (
    <th scope="col" class={props.class} aria-sort={aria(props.k)}>
      <button type="button" class="sort" data-sort={props.k} onClick={by(props.k)}>
        {props.children}
      </button>
    </th>
  );
  const pick = (c: Connection, e: MouseEvent & { currentTarget: HTMLElement }) => {
    // Text selected by the pointer is for copying: the press that ended it opens nothing.
    const s = getSelection();
    if (e.detail && s && !s.isCollapsed && e.currentTarget.contains(s.anchorNode)) {
      return;
    }
    selectedConn.set(c.id);
  };
  const keys = (c: Connection, e: KeyboardEvent) => {
    if (e.target !== e.currentTarget) {
      return;
    }
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      selectedConn.set(c.id);
      flush();
      if (details()) {
        focusTitle();
      }
    } else if (e.key === "Escape" && selectedConn.v === c.id) {
      e.preventDefault();
      selectedConn.set(null);
    }
  };
  const showFresh = () => {
    const keyboard = document.activeElement?.closest(".fresh-slot");
    take();
    flush();
    toStart(box);
    if (keyboard) {
      box.querySelector<HTMLElement>("[data-detail]")?.focus({ preventScroll: true });
    }
  };
  // The button moves below the rows it brought, or is gone: the focus goes to the first of them.
  const showMore = () => {
    const next = list().at(limit())?.id;
    setLimit(limit() + PAGE);
    flush();
    document.querySelector<HTMLElement>(rowOf(next))?.focus({ preventScroll: true });
  };
  const closeShown = async (e: { currentTarget: HTMLElement }) => {
    const el = e.currentTarget,
      ids = open(),
      n = counted(ids.length, T("соединение"), T("соединения"), T("соединений"));
    if (
      !(await ask({
        title: T`Закрыть ${n}?`,
        text: T("Закроются активные соединения из показанных, остальные останутся. Устройства смогут подключиться снова."),
        ok: T("Закрыть"),
        danger: true,
      }))
    ) {
      return;
    }
    await run(
      el,
      async () => {
        const r = await api<{ closed: number }>("close", { ids }, { check: closed(ids) });
        toast(T`Закрыто: ${num(r.closed)}`);
      },
      { focus: "#filter" },
    );
  };
  const panel = () => view.get() === "connections" && selectedConn.get() && details();
  return (
    <Page
      name="connections"
      top={
        <>
          <DemoChip />
          <span class="sp" />
          <PauseButton />
        </>
      }
    >
      <div class="bar">
        <label class="search">
          <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
            <circle cx="11" cy="11" r="6.5" />
            <path d="M16 16l4 4" />
          </svg>
          <input
            id="filter"
            data-search
            type="search"
            aria-label={T("Поиск")}
            placeholder={T("Клиент, домен, IP, вход, выход, правило")}
            value={connFilter()}
            onInput={(e) => setConnFilter(e.currentTarget.value)}
          />
        </label>
        <div class="seg scroll" role="group" id="connection-state" aria-label={T("Состояние")}>
          <For each={MODES}>
            {([k, name]) => (
              <button
                type="button"
                data-mode={k}
                title={k === "failed" ? T("Неудачные соединения и предупреждения. Они хранятся дольше обычных.") : undefined}
                class={{ on: connMode() === k }}
                aria-pressed={flag(connMode() === k)}
                onClick={() => setConnMode(k)}
              >
                {name}
              </button>
            )}
          </For>
        </div>
        <label class="sortby">
          <span>{T("Сначала:")}</span>
          <select
            id="connection-sort"
            value={sortName()}
            onChange={(e) => {
              const [key, dir] = SORTS[e.currentTarget.value];
              setSort({ key, dir });
            }}
          >
            <Show when={!sortName()}>
              <option value="" selected disabled>
                {T("по столбцу")}
              </option>
            </Show>
            <For each={Object.entries(SORTS)}>
              {([k, [, , name]]) => (
                <option value={k} selected={sortName() === k}>
                  {name}
                </option>
              )}
            </For>
          </select>
        </label>
        <Filters base={base} />
        <button
          type="button"
          id="toggle-detail"
          class="tbtn"
          aria-pressed={flag(details())}
          title={T("Показать или скрыть панель деталей")}
          onClick={() => setDetails(!details())}
        >
          <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
            <rect x="3" y="4" width="18" height="16" rx="2" />
            <path d="M15 4v16" />
          </svg>
          {T("Детали")}
        </button>
      </div>
      <FilterChips
        close={
          <Show when={narrowed() && open().length}>
            <Act
              id="close-shown"
              class="danger"
              busy={T("Закрывается…")}
              onClick={closeShown}
            >{T`Закрыть показанные (${num(open().length)})`}</Act>
          </Show>
        }
      >
        <span id="connection-count" class="muted">
          {!sure(snap.get()).loaded?.connections
            ? ""
            : shown().length < rows().list.length
              ? T`${num(shown().length)} из ${num(rows().list.length)}`
              : num(rows().list.length)}
          <Show when={base().length > rows().list.length}> · {T`скрыто ${num(base().length - rows().list.length)}`}</Show>
        </span>
      </FilterChips>
      <div class={["split", { open: !!panel() && !narrow() }]}>
        <div class="card conn-scroll" ref={(el) => (box = el)}>
          <div class="fresh-slot" ref={(el) => (slot = el)}>
            <Fresh count={fresh()} onClick={showFresh} />
          </div>
          <table class="conn-table" aria-label={T("Соединения")}>
            <thead>
              <tr>
                <Th k="destination">{T("Назначение")}</Th>
                <Th k="route">{T("Маршрут")}</Th>
                <Th k="traffic" class="r">
                  {T("Трафик")}
                </Th>
                <Th k="time" class="r">
                  {T("Время")}
                </Th>
              </tr>
            </thead>
            <tbody id="connection-rows" ref={(el) => (body = el)}>
              <For
                each={shown()}
                keyed={(c) => c.id}
                fallback={
                  <tr class="none">
                    <td colspan="4">
                      <None />
                    </td>
                  </tr>
                }
              >
                {(c) => (
                  <>
                    <tr
                      data-detail={c().id}
                      class={{ sel: selectedConn.get() === c().id, closed: c().closed, fault: !!trouble(c()) }}
                      tabindex="0"
                      aria-current={selectedConn.get() === c().id ? "true" : undefined}
                      onClick={(e) => pick(c(), e)}
                      onKeyDown={(e) => keys(c(), e)}
                    >
                      <td>
                        <span class="ell addr" title={visible(c().destination)}>
                          {visible(c().destination)}
                        </span>
                        <span class="sub mono" title={[visible(c().user), c().source].filter(Boolean).join(" · ")}>
                          <Show when={c().user}>
                            <b class="who">{visible(c().user)}</b> ·{" "}
                          </Show>
                          {c().network}·{c().protocol || "—"} · {c().source}
                        </span>
                      </td>
                      <td>
                        <span class="ell route" title={routeText(c())}>
                          {routeText(c())}
                        </span>
                        <Show when={trouble(c())}>{(f) => <span class={["why", f().bad ? "bad" : "warn"]}>{f().text}</span>}</Show>
                        <Show when={c().queries?.length}>
                          <span class="sub mono">
                            {T("запрос")} {visible(c().queries?.[0])}
                          </span>
                        </Show>
                        <span class="sub">{c().inbound}</span>
                      </td>
                      <td class="r mono">
                        <Show when={!c().closed} fallback="—">
                          <span class="rates">
                            <Rates c={c()} />
                          </span>
                        </Show>
                        <span class="sub total">
                          ↓ {bytes(c().down)} · ↑ {bytes(c().up)}
                        </span>
                      </td>
                      <td class="r" title={stateText(c())}>
                        {duration(c().elapsed_ms)}
                        <span class="sub">{stateText(c())}</span>
                      </td>
                    </tr>
                    <Show when={selectedConn.get() === c().id && !(narrow() && details())}>
                      <TraceRow c={c()} />
                    </Show>
                  </>
                )}
              </For>
            </tbody>
          </table>
          <Show when={shown().length < list().length}>
            <button
              type="button"
              id="connection-more"
              class="more"
              onClick={showMore}
            >{T`Показать ещё ${Math.min(PAGE, list().length - shown().length)}`}</button>
          </Show>
        </div>
        <Show when={panel()}>
          <Show when={narrow()} fallback={<Panel c={selected()} />}>
            <Sheet c={selected()} />
          </Show>
        </Show>
      </div>
    </Page>
  );
}

// What a link is about may come only after the section opens: `pending` tells which connections it
// is, and once they are here the filters that hide all of them step aside.
function reveal(): void {
  const about = pending && snap.v?.connections.filter(pending);
  if (!about?.length) {
    return;
  }
  pending = null;
  const f = filters();
  if (about.some((c) => !hiddenBy(f, c))) {
    return;
  }
  const inTheWay = GROUPS.filter((g) => about.some((c) => hiddenIn(f, g, c))),
    values = new Set(inTheWay.flatMap(([k, , get]) => about.flatMap((c) => get(c).map((v) => k + ":" + v))));
  setLinked({
    off: f.off.filter((key) => !values.has(key)),
    only: Object.fromEntries(Object.entries(f.only).filter(([k]) => !inTheWay.some((g) => g[0] === k))),
    about: f.about,
  });
}
/** Opens the section with what a link was about: a text, a client, an outbound or one connection. */
export function goConnections({ search = "", client, outbound, inbound }: Names & { search?: string } = {}): void {
  selectedConn.set(null);
  setMode("all");
  setFilter(search);
  pending = (c) => matches(c, words(search));
  link({ client, outbound, inbound });
  flush();
  reveal();
  flush();
  if (view.v === "connections") {
    nav.moved(true);
  } else {
    tab("connections");
  }
}
export function showConnection(id: string): void {
  setFilter("");
  setMode("all");
  setLinked(null);
  selectedConn.set(id);
  pending = (c) => c.id === id;
  reveal();
  flush();
  tab("connections");
  flush();
  if (details()) {
    focusTitle();
  }
}
