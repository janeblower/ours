import { For, Show, createEffect, createMemo, createRoot, createSignal, flush } from "solid-js";
import { T, counted, plural } from "./i18n.js";
import { snap, demo, action, paused, api, downloadError, refresh, toast, run, view } from "./store.js";
import { bytes, clock, dateTime, day, duration, isAddress, ms, rate as speed, target, visible } from "./util.js";
import { Act, Empty, Hint, locked } from "./ui/kit.jsx";
import * as nav from "./nav.js";
import { GROUP_TYPES, ruleNumbers, yamlIndex } from "./graph.js";
import { RANKS } from "./words.js";
import { Page, PauseButton, DemoChip } from "./App.jsx";
import { openObject } from "./Graph.jsx";
import { goConnections } from "./Connections.jsx";
import { goAdblockLog } from "./Adblock.jsx";
import { openAdd } from "./Add.jsx";

const GROUP_EXAMPLE = `auto:\n  members: [direct]\n  rank:\n    delay:\n      probe:\n        url: http://probe.example.net/generate_204\n        interval: 1m`;
const HOUR = 3600e3,
  DAY = 864e5;

// The address is written from what the new page shows, so that has to be there first.
const arrive = (go) => {
  go();
  flush();
  nav.moved();
};
// A number stays on one line with its arrow and its unit.
const tight = (s) => s.replace(/([↓↑\d]) /g, "$1\u00a0");
/** A name that opens its connections; `kind` is `outbound` or `client`. */
function Conns(props) {
  const open = (e) => {
    if (e.ctrlKey || e.metaKey || e.shiftKey) return;
    e.preventDefault();
    arrive(() => goConnections({ [props.kind || "outbound"]: props.name }));
  };
  return (
    <a
      class={["obj", props.class]}
      href={nav.address("connections", { params: { [props.kind || "outbound"]: props.name } })}
      title={props.title || T`Соединения: ${visible(props.name)}`}
      onClick={open}
    >
      {props.children || visible(props.name)}
    </a>
  );
}
/** Shows a row of this page: what a warning is about. */
function showRow(selector) {
  const row = document.querySelector(selector);
  if (!row) return;
  row.scrollIntoView({ block: "center" });
  row.focus({ preventScroll: true });
  row.animate([{ boxShadow: "inset 0 0 0 2px var(--flow)" }, { boxShadow: "inset 0 0 0 2px transparent" }], 1600);
}
const rowOf = (kind, name) => `[data-${kind}-row="${CSS.escape(name)}"]`;

// What the groups say about the exits. A delay: a number, null — the last check failed, undefined — nobody measured.
const chosenOf = (g) => [...new Set([...(g.chosen?.tcp || [g.tcp]), ...(g.chosen?.udp || [g.udp])])].filter(Boolean);
function look(s) {
  const groups = new Map((s?.groups || []).map((g) => [g.tag, g])),
    exits = new Set((s?.config.outbounds || []).map((o) => o.tag)),
    last = new Map();
  for (const g of groups.values())
    for (const d of g.delays) if (!(last.get(d.tag)?.at > g.probed_ms)) last.set(d.tag, { ms: d.ms, at: g.probed_ms });
  // A server that left its subscription is still written in the group.
  const members = (g) => g.members.filter((m) => !m.includes("/") || exits.has(m));
  const delay = (tag, seen = new Set()) => {
    const g = groups.get(tag);
    if (!g || seen.has(tag)) return last.get(tag)?.ms;
    seen.add(tag);
    if (!members(g).length) return null;
    const got = chosenOf(g).map((m) => delayIn(g, m, seen)),
      good = got.filter((x) => x != null);
    return good.length ? Math.min(...good) : got.includes(undefined) ? undefined : null;
  };
  // A group that measures picks by its own numbers; for one chosen by hand the newest known are taken.
  const delayIn = (g, m, seen) => {
    const own = g.kind !== "manual" && !groups.has(m) && g.delays.find((d) => d.tag === m);
    return own ? own.ms : delay(m, seen);
  };
  /** Why a group does not work: `empty`, `dead`, `chosen`, or nothing. */
  const trouble = (g) => {
    const all = members(g);
    return !all.length
      ? "empty"
      : all.every((m) => delayIn(g, m) === null)
        ? "dead"
        : chosenOf(g).every((m) => delayIn(g, m) === null)
          ? "chosen"
          : "";
  };
  const path = (tag) => {
    const out = [];
    for (let t = tag; t && !out.includes(t); t = groups.has(t) ? chosenOf(groups.get(t))[0] : "") out.push(t);
    return out;
  };
  return { groups, members, delayIn, trouble, path };
}
const world = createRoot(() => createMemo(() => look(snap.get())));
const arrows = (tags) => tags.map(visible).join(" → ");
const finalTag = () => {
  const c = snap.get().config;
  return c.route?.final || (c.outbounds || []).find((o) => !GROUP_TYPES.includes(o.type))?.tag || "direct";
};

function Stats() {
  const s = () => snap.get();
  const cfg = () => s().config;
  const outbounds = () => cfg().outbounds || [];
  const groups = () => outbounds().filter((o) => GROUP_TYPES.includes(o.type)).length;
  const rate = (key) => s()[key];
  const rules = () => cfg().route?.rules || [],
    ownRules = () => rules().filter((_, i) => yamlIndex(`route.rules[${i}]`, s().objects) !== null);
  const inbounds = () => (cfg().inbounds || []).map((v, i) => v.tag || i).join(", ");
  return (
    <div id="summary" class="stats">
      <div class="stat">
        <div class="k">{T("Соединения")}</div>
        <div class="v">
          {s().total_live}
          <small>/ {s().shown}</small>
        </div>
        <div class="s">{T("активные / в истории")}</div>
      </div>
      <div class="stat">
        <div class="k">{T("Трафик")}</div>
        <div class="v">
          {speed(rate("down_rate")).split(" ")[0]}
          <small>{speed(rate("down_rate")).split(" ")[1]} ↓</small>
        </div>
        <div class="s">↑ {speed(rate("up_rate"))}</div>
        <div class="s" id="traffic-total">
          {tight(T`всего ↓ ${bytes(s().down)} ↑ ${bytes(s().up)}`)}
        </div>
        <Show when={s().started_ms}>
          <div class="s" id="uptime">{T`работает ${duration(Math.max(0, s().now_ms - s().started_ms))}`}</div>
        </Show>
      </div>
      <div class="stat">
        <div class="k">{T("Входы")}</div>
        <div class="v">{(cfg().inbounds || []).length}</div>
        <div class="s ell">{inbounds() || T("не настроены")}</div>
      </div>
      <div class="stat">
        <div class="k">{T("Выходы")}</div>
        <div class="v">
          {outbounds().length - groups()}
          <Show when={groups()}>
            <small>+ {counted(groups(), T("группа"), T("группы"), T("групп"))}</small>
          </Show>
        </div>
        <div class="s ell">{T("по умолчанию — ") + finalTag()}</div>
      </div>
      <div class="stat">
        <div class="k">{T("Правила")}</div>
        <div class="v">{ownRules().length}</div>
        <Show when={rules().length > ownRules().length}>
          <div class="s">{T` + ${rules().length - ownRules().length} из dns.listen`}</div>
        </Show>
        <div class="s">{counted((cfg().route?.rule_set || []).length, "rule-set", "rule-set", "rule-set")}</div>
      </div>
    </div>
  );
}

function groupTrouble(g, kind) {
  const names = chosenOf(g)
    .map((m) => short(m, g))
    .join(", ");
  if (g.gone && kind !== "empty") return T`выбранный ${server(g.gone)} пропал, а ${server(chosenOf(g)[0] || "—")} вместо него не отвечает`;
  return kind === "empty"
    ? T("нет серверов, соединения отклоняются")
    : kind === "dead"
      ? T("нет рабочих выходов")
      : T`выбранный ${names} не отвечает`;
}
function troubles() {
  const s = snap.get(),
    w = world(),
    out = [],
    told = new Set();
  const path = w.path(finalTag()),
    broken = path.filter((t) => w.groups.has(t) && w.trouble(w.groups.get(t)));
  if (broken.length) {
    // The innermost group is the one to look at; those above it fail because of it.
    const tag = broken.at(-1),
      g = w.groups.get(tag);
    path.forEach((t) => told.add(t));
    out.push({
      kind: "bad",
      text: T`Маршрут по умолчанию не работает: ${arrows(path)}`,
      why: T`группа ${tag}: ${groupTrouble(g, w.trouble(g))}`,
      go: () => showRow(rowOf("group", tag)),
    });
  }
  for (const g of w.groups.values()) {
    const kind = !told.has(g.tag) && w.trouble(g);
    if (kind) out.push({ kind: "bad", text: T`Группа ${g.tag}: ${groupTrouble(g, kind)}`, go: () => showRow(rowOf("group", g.tag)) });
  }
  for (const { o, p } of peers())
    if (!p.client && !connected(p))
      out.push({
        kind: "bad",
        text: T`Туннель ${o.tag}: ${p.handshake_ms == null ? T("нет рукопожатия") : T("нет связи")}`,
        go: () => showRow(rowOf("tunnel", o.tag)),
      });
  for (const x of s.subscriptions || []) {
    const e = limits(x.userinfo),
      over = e.filter((l) => l.kind === "bad").map((l) => l.text);
    if (x.error || over.length)
      out.push({
        kind: over.length ? "bad" : "warn",
        text: T`Подписка ${x.name}: ${over.join(", ") || T("не обновилась")}`,
        why: x.error ? downloadError(x.error) : "",
        go: () => showRow(rowOf("sub", x.name)),
      });
  }
  const a = s.adblock;
  if (a) {
    const text = !a.enabled
      ? T("Adblock выключен в конфиге: реклама не блокируется")
      : a.no_dns
        ? T("Adblock не работает: в конфиге нет раздела dns")
        : a.stopped
          ? T("Adblock остановлен: реклама не блокируется")
          : a.paused_until * 1000 > s.now_ms
            ? T`Adblock на паузе до ${clock(a.paused_until * 1000)}: реклама не блокируется`
            : a.loaded < a.total
              ? T`Adblock: загружено списков ${a.loaded} из ${a.total}`
              : "";
    if (text)
      out.push({
        kind: "warn",
        text,
        go: () => arrive(() => nav.go({ view: "adblock", sub: a.enabled && a.loaded < a.total && !a.stopped && a.active ? "lists" : "" })),
      });
  }
  return out;
}
function Health() {
  const issues = () => snap.get().graph.reduce((n, c) => n + c.unresolved.length, 0),
    list = createMemo(troubles);
  return (
    <>
      <Show when={list().length}>
        <div id="troubles" role="status" aria-label={T("Предупреждения")}>
          <For each={list()} keyed={(x) => x.text}>
            {(x) => (
              <button type="button" class={["alert", x().kind]} onClick={() => x().go()}>
                <span class="alert-text">
                  {x().text}
                  <Show when={x().why}>
                    <span class="why">{x().why}</span>
                  </Show>
                </span>
                <span aria-hidden="true">→</span>
              </button>
            )}
          </For>
        </div>
      </Show>
      <Show when={issues() || snap.get().omitted}>
        <div id="health" class="alert warn">
          {issues()
            ? T`Неразрешённых ссылок: ${issues()}`
            : T`Диагностика заполнена: ${snap.get().omitted} соединений пропущено; проксирование продолжается`}
        </div>
      </Show>
    </>
  );
}

// The name of the subscription is not repeated in its own group.
const short = (tag, g) => visible(tag.startsWith(g.tag + "/") ? tag.slice(g.tag.length + 1) : tag);
const server = (tag) => visible(tag.slice(tag.indexOf("/") + 1));
const BEST = 5;
function Members(props) {
  const [open, setOpen] = createSignal(false);
  const g = () => props.group,
    order = () => g().kind === "order",
    delay = (m) => world().delayIn(g(), m);
  const rank = (m) => {
    const d = delay(m);
    return d === null ? Infinity : (d ?? 1e9);
  };
  const all = createMemo(() => {
    const m = world().members(g());
    const on = chosenOf(g()),
      first = (x) => (on.includes(x) ? 0 : 1);
    return order() ? m : [...m].sort((a, b) => first(a) - first(b) || (rank(a) === rank(b) ? 0 : rank(a) - rank(b)));
  });
  const shown = createMemo(() => {
    const on = chosenOf(g()),
      few = [
        ...on.filter((m) => all().includes(m)),
        ...all()
          .filter((m) => !on.includes(m))
          .slice(0, BEST),
      ];
    return open() || all().length <= few.length + 1 ? all() : order() ? all().filter((m) => few.includes(m)) : few;
  });
  const text = (m) =>
    g().pending?.includes(m) ? T("проверяется…") : delay(m) === null ? T("ошибка") : delay(m) === undefined ? "" : ms(delay(m));
  return (
    <div class="lat">
      <For each={shown()}>
        {(m) => (
          <Conns
            name={m}
            title={visible(m) + (text(m) ? " · " + text(m) : "")}
            class={{ cur: chosenOf(g()).includes(m), err: delay(m) === null && !g().pending?.includes(m) }}
          >
            <span class="ell">
              {order() ? g().members.indexOf(m) + 1 + ". " : ""}
              {short(m, g())}
            </span>
            <Show when={text(m)}>
              {" "}
              <span>{text(m)}</span>
            </Show>
          </Conns>
        )}
      </For>
      <Show when={shown().length < all().length || open()}>
        <button
          type="button"
          class="link small"
          data-more={g().tag}
          aria-expanded={String(open())}
          aria-label={open() ? T`Свернуть группу ${g().tag}` : undefined}
          onClick={() => setOpen(!open())}
        >
          {open() ? T("свернуть") : T`ещё ${all().length - shown().length}`}
        </button>
      </Show>
    </div>
  );
}
const STILL = T("Проверка ещё идёт, результаты появятся в таблице");
function Groups() {
  const probe = (tag) => async () => {
    // The answer waits for silent servers; what is being checked shows before it.
    setTimeout(refresh, 400);
    const r = await api("probe", { group: tag, wait_ms: 4000 });
    toast(r.checked ? T`Группа ${tag} проверена` : STILL);
  };
  const select = (g, member) =>
    action(async () => {
      await api("select", { group: g.tag, member }, { check: (s) => s.groups.find((x) => x.tag === g.tag)?.tcp === member });
      toast(T("Выбор группы изменён"));
    });
  const label = (g, m) => {
    const d = world().delayIn(g, m);
    return short(m, g) + (d === undefined ? "" : " · " + (d === null ? T("ошибка") : ms(d)));
  };
  const Exits = (props) => (
    <For each={props.tags}>
      {(m) => (
        <Conns name={m} class="ell exit">
          {short(m, props.group)}
        </Conns>
      )}
    </For>
  );
  return (
    <div class="card" id="groups">
      <header>
        <h3>{T("Группы выходов")}</h3>
      </header>
      <Show
        when={snap.get().groups.length}
        fallback={
          <Empty
            path="groups"
            example={GROUP_EXAMPLE}
            why={T(
              "Группа собирает несколько выходов и сама выбирает рабочий или самый быстрый. Пока групп нет, соединения идут в один выход.",
            )}
            label={T("Добавить группу в YAML")}
          />
        }
      >
        <table aria-label={T("Группы выходов")}>
          <thead>
            <tr>
              <th scope="col">{T("Группа")}</th>
              <th scope="col">{T("Тип")}</th>
              <th scope="col">{T("Выход")}</th>
              <th scope="col">{T("Участники")}</th>
            </tr>
          </thead>
          <tbody>
            <For each={snap.get().groups} keyed={(g) => g.tag}>
              {(g) => {
                const trouble = () => world().trouble(g()),
                  empty = () => trouble() === "empty";
                const tcp = () => g().chosen?.tcp || [g().tcp].filter(Boolean),
                  udp = () => g().chosen?.udp || [g().udp].filter(Boolean),
                  same = () => tcp().join() === udp().join();
                return (
                  <tr data-group-row={g().tag} tabindex="-1" class={{ "row-bad": !!trouble(), "row-warn": !trouble() && !!g().gone }}>
                    <td>
                      <b>
                        <Conns name={g().tag} class="ell" />
                      </b>
                      <Show when={!empty()}>
                        <Act
                          own
                          class="small"
                          attrs={{ "data-probe": g().tag }}
                          label={T`Проверить группу ${g().tag}`}
                          disabled={demo()}
                          busy={T("Проверяется…")}
                          run={probe(g().tag)}
                        >
                          {T("Проверить")}
                        </Act>
                      </Show>
                    </td>
                    <td>
                      <span class="tag" title={"rank: " + g().kind}>
                        {RANKS[g().kind] || g().kind}
                      </span>
                    </td>
                    <td>
                      <Show when={!empty()} fallback={<span class="muted">—</span>}>
                        <Show
                          when={g().kind === "manual"}
                          fallback={
                            <span class="exits">
                              <Show
                                when={same()}
                                fallback={
                                  <>
                                    <span class="sub">TCP</span>
                                    <Exits tags={tcp()} group={g()} />
                                    <span class="sub">UDP</span>
                                    <Exits tags={udp()} group={g()} />
                                  </>
                                }
                              >
                                <Exits tags={tcp()} group={g()} />
                              </Show>
                            </span>
                          }
                        >
                          <select
                            data-group={g().tag}
                            aria-label={T("Участник группы ") + g().tag}
                            disabled={demo() || locked()}
                            value={g().tcp}
                            onChange={(e) => select(g(), e.currentTarget.value)}
                          >
                            <For each={world().members(g())}>
                              {(m) => (
                                <option value={m} selected={m === g().tcp}>
                                  {label(g(), m)}
                                </option>
                              )}
                            </For>
                          </select>
                          <Show when={!same()}>
                            <span class="sub">
                              UDP{" "}
                              {udp()
                                .map((m) => short(m, g()))
                                .join(", ") || "—"}
                            </span>
                          </Show>
                        </Show>
                      </Show>
                    </td>
                    <td>
                      <Show when={!empty()} fallback={<span class="bad">{T("нет серверов, соединения отклоняются")}</span>}>
                        <Members group={g()} />
                      </Show>
                      <Show when={g().gone && !empty()}>
                        <p class="note warn">
                          {trouble()
                            ? groupTrouble(g(), trouble())
                            : T`выбранный ${server(g().gone)} пропал, работает ${server(chosenOf(g())[0] || "—")}`}
                        </p>
                      </Show>
                      <Show when={g().pending?.length}>
                        <p class="note muted" role="status">
                          {STILL}
                        </p>
                      </Show>
                    </td>
                  </tr>
                );
              }}
            </For>
          </tbody>
        </table>
      </Show>
    </div>
  );
}

// A WireGuard session lives 180 s (REJECT_AFTER_TIME); an older handshake leaves none.
const SESSION_MS = 180e3,
  FOLD = 3;
const peers = () =>
  (snap.get().outbounds || []).flatMap((o) => (o.status.peers || []).map((p) => ({ o, p, key: `${o.tag}/${p.public_key}` })));
const age = (p) => snap.get().now_ms - p.handshake_ms;
const connected = (p) => p.handshake_ms != null && age(p) < SESSION_MS;
function Tunnels() {
  const [open, setOpen] = createSignal(false);
  // A client that sleeps is no failure; a tunnel this router goes out through is.
  const client = (x) => x.p.client,
    away = (x) => client(x) && !connected(x.p);
  const clients = () => peers().filter(client),
    off = () => peers().filter(away);
  // As in «Клиенты» and «Трафик», ↓ is what people receive; the counters of a peer are the router's own.
  const sent = (p) => [p.tx, p.tx_rate],
    got = (p) => [p.rx, p.rx_rate],
    down = (x) => (client(x) ? sent : got)(x.p),
    up = (x) => (client(x) ? got : sent)(x.p);
  const rows = () => [...peers().filter((x) => !away(x)), ...(open() || off().length <= FOLD ? off() : [])];
  const state = (x) =>
    connected(x.p)
      ? ["ok", T("подключён")]
      : client(x)
        ? ["", T("не в сети")]
        : ["bad", x.p.handshake_ms == null ? T("нет рукопожатия") : T("нет связи")];
  return (
    <Show when={peers().length}>
      <div class="card" id="tunnels">
        <header>
          <h3>{T("Туннели")}</h3>
          <Show when={clients().length}>
            <span class="muted small">{T`в сети ${clients().length - off().length} из ${clients().length}`}</span>
          </Show>
        </header>
        <table aria-label={T("Туннели")}>
          <thead>
            <tr>
              <th scope="col">{T("Туннель")}</th>
              <th scope="col">{T("Клиент или сервер")}</th>
              <th scope="col">{T("Состояние")}</th>
              <th scope="col">{T("Рукопожатие")}</th>
              <th scope="col" class="r">
                <span aria-hidden="true">↓</span>
                <span class="vh">{T("Получено")}</span>
              </th>
              <th scope="col" class="r">
                <span aria-hidden="true">↑</span>
                <span class="vh">{T("Отправлено")}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            <For each={rows()} keyed={(x) => x.key}>
              {(x) => (
                <tr data-tunnel={x().o.tag} data-tunnel-row={x().o.tag} tabindex="-1" class={{ "row-bad": state(x())[0] === "bad" }}>
                  <td>
                    <b>
                      <Conns name={x().o.tag} class="ell" />
                    </b>
                    <span class="sub">{`${x().o.status.mode} · ${x().o.status.interface} · MTU\u00a0${x().o.status.mtu}`}</span>
                  </td>
                  <td>
                    <Show
                      when={x().p.name}
                      fallback={
                        <span class="mono" title={x().p.public_key}>
                          {x().p.endpoint || x().p.public_key.slice(0, 8) + "…"}
                        </span>
                      }
                    >
                      <Conns kind="client" name={x().p.name} class="ell" />
                    </Show>
                    <Show when={x().p.name || x().p.endpoint}>
                      <span class="sub mono" title={x().p.public_key}>
                        {(x().p.name && x().p.endpoint) || x().p.public_key.slice(0, 8) + "…"}
                      </span>
                    </Show>
                  </td>
                  <td>
                    <span class={"tag " + state(x())[0]}>{state(x())[1]}</span>
                  </td>
                  <td>{x().p.handshake_ms == null ? "—" : T`${duration(age(x().p))} назад`}</td>
                  <td class="r" data-dir="↓">
                    {speed(down(x())[1])}
                    <span class="sub">{bytes(down(x())[0])}</span>
                  </td>
                  <td class="r" data-dir="↑">
                    {speed(up(x())[1])}
                    <span class="sub">{bytes(up(x())[0])}</span>
                  </td>
                </tr>
              )}
            </For>
          </tbody>
        </table>
        <Show when={off().length > FOLD}>
          <button type="button" class="link foldrow" id="tunnels-more" aria-expanded={String(open())} onClick={() => setOpen(!open())}>
            {open() ? T("свернуть") : T`ещё ${off().length} не в сети`}
          </button>
        </Show>
      </div>
    </Show>
  );
}

const REJECT_METHODS = { drop: T("без ответа"), reply: T("с ответом") };
function decisionText(r) {
  switch (r.decision) {
    case "outbound":
      return T("выход ") + arrows(world().path(r.outbound));
    case "default":
      return T("по умолчанию (route.final) → ") + arrows(world().path(r.outbound));
    case "reject":
      return T("отклонить") + (REJECT_METHODS[r.method] ? " " + REJECT_METHODS[r.method] : "");
    case "hijack-dns":
      return T("перехват DNS");
    default:
      return r.decision;
  }
}
const RuleLink = (props) => (
  <button type="button" class="link" title={T("Показать правило в графе")} onClick={() => openObject(props.id)}>
    {props.children}
  </button>
);
export function TraceList(props) {
  const section = () => props.section || "route",
    objects = () => snap.get().objects;
  return (
    <Show when={props.trace.length} fallback={<p class="muted">{T("Правила не проверялись или трассировка недоступна.")}</p>}>
      <ol class="trace">
        <For each={props.trace}>
          {(t) => (
            <li class={t.matched ? "hit" : "miss"}>
              <i title={ruleNumbers(section(), t.index, objects())}>{yamlIndex(`${section()}.rules[${t.index}]`, objects()) ?? "dns"}</i>
              <span>
                <RuleLink id={`${section()}.rules[${t.index}]`}>{t.rule || T("Любое соединение")}</RuleLink>{" "}
                <span class="pill">{t.action}</span>
                <span class="sub">
                  {t.matched ? T("совпало") : T("не совпало")}
                  {t.why ? " · " + t.why : ""}
                </span>
              </span>
            </li>
          )}
        </For>
      </ol>
    </Show>
  );
}
const Trace = (props) => (
  <details>
    <summary>{counted(props.trace.length, T("правило проверено"), T("правила проверено"), T("правил проверено"))}</summary>
    <TraceList trace={props.trace} section={props.section} />
  </details>
);

const PROTOCOLS = ["tls", "http", "quic", "dns", "stun", "bittorrent", "dtls", "ssh", "rdp", "ntp"];
const TYPES = ["A", "AAAA", "HTTPS", "CNAME", "MX", "TXT", "SRV", "PTR"];

const Wrong = (props) => (
  <Show when={props.text}>
    <span class="bad" id={props.id} role="alert">
      {props.text}
    </span>
  </Show>
);
const SourceField = (props) => (
  <label>
    {T("Источник")}
    <input
      id={props.id}
      name="source"
      placeholder="10.0.0.41"
      autocomplete="off"
      aria-invalid={props.error ? "true" : undefined}
      aria-describedby={props.error ? props.id + "-error" : undefined}
      onInput={props.onInput}
    />
    <Wrong id={props.id + "-error"} text={props.error} />
  </label>
);
const BAD_SOURCE = T("Нужен IP-адрес устройства, например 10.0.0.41");

function ConnectionCheck(props) {
  const [result, setResult] = createSignal(null),
    [wrong, setWrong] = createSignal({});
  // Names, not objects: those are new with every poll, and the choice would be lost with its option.
  const inbounds = createMemo(() => (snap.get().config.inbounds || []).map((v, i) => v.tag || String(i)));
  let form;
  const submit = (e) => {
    e.preventDefault();
    const f = Object.fromEntries([...new FormData(form)].map(([k, v]) => [k, v.trim()])),
      to = target(f.destination);
    const bad = {
      destination: to ? "" : T("Не похоже на адрес. Примеры: example.org:443, https://example.org/page, 192.0.2.7"),
      source: f.source && !isAddress(f.source) ? BAD_SOURCE : "",
    };
    setWrong(bad);
    if (bad.destination || bad.source) {
      form.elements[bad.destination ? "destination" : "source"].focus();
      setResult(null);
      return;
    }
    const destination = `${to.host}:${to.port}`;
    run(e.submitter, async () => setResult({ ...(await api("route", { ...f, destination })), asked: f, to }));
  };
  const from = (r) =>
    [
      T`вход ${r.asked.inbound}`,
      r.asked.network,
      r.asked.protocol,
      r.asked.source && T`источник ${r.asked.source}`,
      r.asked.domain && T`домен sniff ${r.asked.domain}`,
      r.asked.client && T`клиент ${r.asked.client}`,
    ]
      .filter(Boolean)
      .join(" · ");
  const hit = (r) => (r.decision === "default" ? null : r.trace.at(-1));
  return (
    <form id="route-connection" class="pad" hidden={props.hidden} ref={(el) => (form = el)} onSubmit={submit}>
      <div class="fields">
        <label class="wide">
          {T("Назначение")}
          <input
            id="destination"
            data-search
            name="destination"
            placeholder="https://example.org/page"
            autocomplete="off"
            required
            aria-invalid={wrong().destination ? "true" : undefined}
            aria-describedby={wrong().destination ? "destination-error" : undefined}
            onInput={() => setWrong({ ...wrong(), destination: "" })}
          />
          <Wrong id="destination-error" text={wrong().destination} />
        </label>
        <label>
          {T("Вход")}
          <select id="route-inbound" name="inbound" required disabled={!inbounds().length}>
            <For each={inbounds()}>{(tag) => <option value={tag}>{tag}</option>}</For>
          </select>
        </label>
        <label>
          {T("Сеть")}
          <select id="network" name="network">
            <option>tcp</option>
            <option>udp</option>
          </select>
        </label>
        <label>
          {T("Протокол")}
          <select id="protocol" name="protocol">
            <option value="">{T("Не задан")}</option>
            <For each={PROTOCOLS}>{(p) => <option>{p}</option>}</For>
          </select>
        </label>
        <SourceField id="route-source" error={wrong().source} onInput={() => setWrong({ ...wrong(), source: "" })} />
      </div>
      <details class="extra">
        <summary>{T("Ещё условия")}</summary>
        <div class="fields two">
          <label>
            {T("Домен sniff")}
            <input id="route-domain" name="domain" placeholder="example.org" autocomplete="off" />
          </label>
          <label>
            {T("Клиент")}
            <input id="route-client" name="client" placeholder="chromium" autocomplete="off" list="route-clients" />
          </label>
          <datalist id="route-clients">
            <For each={["chromium", "firefox", "safari", "quic-go"]}>{(c) => <option value={c} />}</For>
          </datalist>
        </div>
        <p class="note muted">
          {T(
            "Домен sniff — имя, которое ours прочитает в самом соединении, когда назначение — IP. Клиент — программа, узнанная по отпечатку TLS или QUIC.",
          )}
        </p>
      </details>
      <div class="actions">
        <Show when={!inbounds().length}>
          <span class="muted" id="no-inbounds">
            {T("Сначала добавьте вход:")}{" "}
            <button type="button" class="link" id="route-add" onClick={() => openAdd("inbound")}>
              {T("Добавить")}
            </button>
          </span>
        </Show>
        <Act type="submit" class="primary" disabled={!inbounds().length} busy={T("Проверяется…")}>
          {T("Проверить")}
        </Act>
      </div>
      <div id="route-result" aria-live="polite">
        <Show when={result()}>
          {(r) => (
            <div class="result">
              <b>
                {r().destination}: {decisionText(r())}
              </b>
              <span class="how">
                {r().to.given
                  ? T`Разобрано: ${r().to.host}, порт ${r().to.port}`
                  : T`Разобрано: ${r().to.host}, порт ${r().to.port} подставлен`}
              </span>
              <span class="how">{from(r())}</span>
              <span class="how">
                <Show
                  when={hit(r())}
                  fallback={<RuleLink id="route.final">{T("Ни одно правило не совпало: маршрут по умолчанию")}</RuleLink>}
                >
                  {(t) => (
                    <RuleLink id={`route.rules[${t().index}]`}>
                      {ruleNumbers("route", t().index, snap.get().objects)}: {t().rule || T("Любое соединение")}
                    </RuleLink>
                  )}
                </Show>
              </span>
              <Trace trace={r().trace} />
            </div>
          )}
        </Show>
      </div>
    </form>
  );
}

const SKIPPED = {
  paused: T("на паузе, не проверяет"),
  stopped: T("остановлен, не проверяет"),
  off: T("выключен в конфиге"),
  skip_adblock: T("не проверяет: у правила или DNS-сервера стоит skip_adblock"),
};
// The server tells what the filter would say even while it does not work.
function verdict(a) {
  if (!a || a.active !== false || a.reason === "skip_adblock") return a;
  const s = snap.get().adblock;
  return { result: "not_checked", reason: s && !s.enabled ? "off" : s?.stopped ? "stopped" : "paused" };
}
function adblockText(a) {
  if (!a) return T("не настроен");
  const by = a.rule ? ` ${a.rule} (${a.list === "rules" ? T("свои правила") : T`список ${a.list}`})` : "";
  switch (a.result) {
    case "blocked":
      return T("заблокирован правилом") + by;
    case "allowed":
      return T("разрешён правилом") + by;
    case "rewritten":
      return T`ответит адресом ${a.target}, правило` + by;
    case "not_checked":
      return a.reason === "client" ? T`не проверяет: фильтр выключен для ${a.who}` : SKIPPED[a.reason] || a.reason;
    default:
      return T("не заблокирован");
  }
}
function DnsCheck(props) {
  const [result, setResult] = createSignal(null),
    [wrong, setWrong] = createSignal({});
  const has = () => !!snap.get().config.dns;
  let form;
  const submit = (e) => {
    e.preventDefault();
    const f = Object.fromEntries([...new FormData(form)].map(([k, v]) => [k, v.trim()])),
      to = target(f.name);
    const bad = { name: to ? "" : T("Не похоже на имя. Пример: example.org"), source: f.source && !isAddress(f.source) ? BAD_SOURCE : "" };
    setWrong(bad);
    if (bad.name || bad.source) {
      form.elements[bad.name ? "name" : "source"].focus();
      setResult(null);
      return;
    }
    run(e.submitter, async () => {
      const r = await api("dns", { ...f, name: to.host });
      setResult({ ...r, adblock: verdict(r.adblock), source: f.source });
    });
  };
  const refused = (r) => r.rule?.action === "reject";
  const title = (r) =>
    refused(r)
      ? T("отклонит правило DNS")
      : r.adblock?.result === "blocked"
        ? T("заблокирован")
        : r.adblock?.result === "rewritten"
          ? T`ответ ${r.adblock.target}`
          : T`спросит ${r.upstream}`;
  const where = (r) => {
    const s = snap.get().config.dns?.servers?.find((s) => s.tag === r.upstream);
    return (
      r.upstream +
      (s ? ` (${s.type} ${s.server})` : "") +
      (["blocked", "rewritten"].includes(r.adblock?.result) ? T(" — не спрашивается") : "")
    );
  };
  return (
    <form id="dns-form" class="pad" hidden={props.hidden} ref={(el) => (form = el)} onSubmit={submit}>
      <div class="fields">
        <label class="wide">
          {T("Имя")}
          <input
            id="dns-name"
            data-search
            name="name"
            placeholder="example.org"
            autocomplete="off"
            required
            aria-invalid={wrong().name ? "true" : undefined}
            aria-describedby={wrong().name ? "dns-name-error" : undefined}
            onInput={() => setWrong({ ...wrong(), name: "" })}
          />
          <Wrong id="dns-name-error" text={wrong().name} />
        </label>
        <label>
          {T("Тип записи")}
          <select id="dns-type" name="type">
            <For each={TYPES}>{(t) => <option>{t}</option>}</For>
          </select>
        </label>
        <SourceField id="dns-source" error={wrong().source} onInput={() => setWrong({ ...wrong(), source: "" })} />
      </div>
      <div class="actions">
        <Show when={!has()}>
          <span class="muted">{T("В конфиге нет раздела dns: имена ищет система.")}</span>
        </Show>
        <Act type="submit" class="primary" disabled={!has()} busy={T("Проверяется…")}>
          {T("Проверить")}
        </Act>
      </div>
      <div id="dns-result" aria-live="polite">
        <Show when={result()}>
          {(r) => (
            <div class="result">
              <b>
                {r().name} {r().type}: {title(r())}
              </b>
              <dl>
                <dt>{T("Правило")}</dt>
                <dd>
                  <Show when={r().rule} fallback={<RuleLink id="dns.final">{T("Ни одно не совпало: dns.final")}</RuleLink>}>
                    {(x) => (
                      <RuleLink id={`dns.rules[${x().index}]`}>
                        {ruleNumbers("dns", x().index, snap.get().objects)}: {x().text || T("Любое соединение")}
                      </RuleLink>
                    )}
                  </Show>
                </dd>
                <Show when={!refused(r())}>
                  <dt>{T("DNS-сервер")}</dt>
                  <dd>{where(r())}</dd>
                </Show>
                <dt>Adblock</dt>
                <dd>
                  {adblockText(r().adblock)}
                  <Show when={r().adblock}>
                    {" "}
                    ·{" "}
                    <button type="button" class="link" onClick={() => arrive(() => goAdblockLog({ search: r().name, client: r().source }))}>
                      {T("в журнал")}
                    </button>
                  </Show>
                </dd>
                <Show when={r().source}>
                  <dt>{T("Источник")}</dt>
                  <dd>{r().source}</dd>
                </Show>
              </dl>
              <Show when={r().trace.length}>
                <Trace trace={r().trace} section="dns" />
              </Show>
            </div>
          )}
        </Show>
      </div>
    </form>
  );
}
const Seg = (props) => (
  <div class="seg" role="group" aria-label={props.label}>
    <For each={props.items}>
      {([k, name]) => (
        <button
          type="button"
          data-pick={k}
          class={{ on: props.value === k }}
          aria-pressed={String(props.value === k)}
          onClick={() => props.onPick(k)}
        >
          {name}
        </button>
      )}
    </For>
  </div>
);
function RouteCheck() {
  const [mode, setMode] = createSignal("connection");
  return (
    <div class="card" id="route-form">
      <header>
        <h3>{T("Проверка маршрута")}</h3>
        <Hint
          text={T("Симуляция на активных правилах. DNS-запросы и определение протокола не выполняются; исходные данные задаются явно.")}
        />
        <span class="sp" />
        <Seg
          label={T("Что проверить")}
          items={[
            ["connection", T("Соединение")],
            ["dns", "DNS"],
          ]}
          value={mode()}
          onPick={setMode}
        />
      </header>
      <ConnectionCheck hidden={mode() !== "connection"} />
      <DnsCheck hidden={mode() !== "dns"} />
    </div>
  );
}

// Seven dates stand side by side only on a wide screen.
const phone = matchMedia("(max-width:860px)"),
  [narrow, setNarrow] = createSignal(phone.matches);
phone.addEventListener("change", (e) => setNarrow(e.matches));
const RANGES = [
    ["24h", T("24 ч")],
    ["7d", T("7 дней")],
    ["30d", T("30 дней")],
  ],
  SLOTS = 4,
  NAMES = 8;
// A name keeps its colour while the page is open, whatever period is shown.
const slots = { client: [], outbound: [] };
const both = (v) => v[0] + v[1],
  add = (a, b) => [a[0] + b[0], a[1] + b[1]];
function roof(max) {
  let unit = 1;
  while (max / unit >= 1000) unit *= 1024;
  return unit * ([1, 2, 5, 10, 20, 50, 100, 200, 500, 1000].find((n) => n * unit >= max) || 1000);
}
function Traffic() {
  const [range, setRange] = createSignal("24h"),
    [by, setBy] = createSignal("client"),
    [data, setData] = createSignal(null),
    [at, setAt] = createSignal(null),
    [whole, setWhole] = createSignal(false);
  let asked = 0;
  const load = async () => {
    const mine = ++asked;
    try {
      const r = await api(`traffic?range=${range()}&by=${by()}`);
      if (mine !== asked) return;
      for (const n of r.names) if (n && slots[r.by].length < SLOTS && !slots[r.by].includes(n)) slots[r.by].push(n);
      setData(r);
    } catch {
      /* The page itself says that the process does not answer. */
    }
  };
  createEffect(
    () => [view.get(), range(), by()],
    ([v]) => {
      if (v !== "overview") return;
      load();
      const id = setInterval(() => {
        if (!paused.v && !document.hidden) load();
      }, 30000);
      return () => clearInterval(id);
    },
  );
  const slot = (n) => {
    const i = slots[data().by].indexOf(n);
    return i < 0 ? 0 : i + 1;
  };
  const parts = (b) => {
    const all = Object.entries(b).map(([n, v]) => ({ n, v, slot: slot(n) })),
      rest = all.filter((x) => !x.slot).reduce((s, x) => add(s, x.v), [0, 0]);
    return [...all.filter((x) => x.slot).sort((a, b) => a.slot - b.slot), ...(both(rest) ? [{ n: "", v: rest, slot: 0 }] : [])].filter(
      (x) => both(x.v),
    );
  };
  const sum = (b) => Object.values(b).reduce(add, [0, 0]);
  const top = createMemo(() => roof(Math.max(1, ...(data()?.series || []).map(([, b]) => both(sum(b))))));
  const totals = createMemo(() => {
    const all = {};
    for (const [, b] of data()?.series || []) for (const [n, v] of Object.entries(b)) all[n] = add(all[n] || [0, 0], v);
    return Object.entries(all).sort((a, b) => !a[0] - !b[0] || both(b[1]) - both(a[1]));
  });
  const hours = () => data().bucket === HOUR;
  // Days are counted by UTC; noon falls on the same date in every zone.
  const date = (t) => day(hours() ? t : t + DAY / 2),
    when = (t) => (hours() ? `${date(t)}, ${clock(t).slice(0, 5)}–${clock(t + HOUR).slice(0, 5)}` : date(t));
  const tick = (t, i) => {
    const n = data().series.length,
      step = n > 24 ? 5 : n > 7 ? 6 : narrow() ? 2 : 1;
    return (n - 1 - i) % step ? "" : hours() ? clock(t).slice(0, 5) : date(t).replace(/,? \d{4}.*/, "");
  };
  const two = (v) => `↓ ${bytes(v[1])} ↑ ${bytes(v[0])}`;
  const keys = (e) => {
    const n = data().series.length,
      now = at() ?? n;
    const to = {
      ArrowLeft: Math.max(0, now - 1),
      ArrowRight: Math.min(n - 1, at() === null ? 0 : now + 1),
      Home: 0,
      End: n - 1,
      Escape: null,
    }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    setAt(to);
  };
  const point = (e) => {
    const i = e.target.closest("[data-i]")?.dataset.i;
    if (i !== undefined) setAt(+i);
  };
  return (
    <div class="card" id="traffic">
      <header>
        <h3>{T("Трафик")}</h3>
        <span class="sp" />
        <Seg
          label={T("Период")}
          items={RANGES}
          value={range()}
          onPick={(k) => {
            setAt(null);
            setRange(k);
          }}
        />
        <Seg
          label={T("Разрез")}
          items={[
            ["client", T("по клиентам")],
            ["outbound", T("по выходам")],
          ]}
          value={by()}
          onPick={setBy}
        />
      </header>
      <Show when={data()}>
        <div class="pad">
          <div class="sums">
            <div>
              <span class="k">{T("Сегодня, UTC")}</span>
              <b id="traffic-today">{two(data().today)}</b>
            </div>
            <div>
              <span class="k">{T("30 дней")}</span>
              <b>{two(data().month)}</b>
            </div>
            <Show when={!hours()}>
              <span class="k">{T("сутки — по UTC")}</span>
            </Show>
          </div>
          <Show when={!data().stored}>
            <Empty
              path="cache"
              example="path: /var/lib/ours/cache"
              label={T("Добавить cache в YAML")}
              why={T("История живёт до перезапуска процесса: в конфиге нет раздела cache.")}
            />
          </Show>
          <Show
            when={totals().length}
            fallback={
              <p class="muted">
                {T("За этот период трафика не было.")}{" "}
                {data().stored ? T("Сколько передано, хранится 30 дней и переживает перезапуск процесса.") : ""}
              </p>
            }
          >
            <div class={["flows", { stale: data().range !== range() || data().by !== by() }]}>
              <div
                class="plot"
                tabindex="0"
                role="group"
                aria-label={T("Трафик по времени: стрелки влево и вправо выбирают столбец")}
                onKeyDown={keys}
                onPointerMove={point}
                onPointerDown={point}
                onPointerLeave={(e) => {
                  if (e.pointerType === "mouse") setAt(null);
                }}
                onFocusOut={() => setAt(null)}
              >
                <div class="axis" aria-hidden="true">
                  <span>{bytes(top()).replace(/[.,]0(?=\s)/, "")}</span>
                  <span>{bytes(top() / 2).replace(/[.,]0(?=\s)/, "")}</span>
                  <span>0</span>
                </div>
                <div class="cols">
                  <For each={data().series} keyed={(x) => x[0]}>
                    {(x, i) => (
                      <div class={["col", { on: at() === i() }]} data-i={i()}>
                        <div class="pile">
                          <For each={parts(x()[1])} keyed={(p) => p.slot}>
                            {(p) => <i class={"s" + p().slot} style={{ height: (both(p().v) / top()) * 100 + "%" }} />}
                          </For>
                        </div>
                        <span class="tick" aria-hidden="true">
                          {tick(x()[0], i())}
                        </span>
                      </div>
                    )}
                  </For>
                </div>
                <div role="status">
                  <Show when={at() !== null && data().series[at()]}>
                    {(b) => {
                      const share = () => ((at() + 0.5) / data().series.length) * 100;
                      return (
                        <div class="tipbox" style={{ left: share() + "%", transform: `translateX(-${share()}%)` }}>
                          <b>{two(sum(b()[1]))}</b>
                          <span class="k">{when(b()[0])}</span>
                          <For each={parts(b()[1])} keyed={(p) => p.slot}>
                            {(p) => (
                              <span class="line">
                                <i class={"key s" + p().slot} />
                                <b>{two(p().v)}</b> <span class="ell">{visible(p().n) || T("остальные")}</span>
                              </span>
                            )}
                          </For>
                        </div>
                      );
                    }}
                  </Show>
                </div>
              </div>
              <div class="names">
                <table aria-label={by() === "client" ? T("Трафик по клиентам") : T("Трафик по выходам")}>
                  <thead>
                    <tr>
                      <th scope="col">{data().by === "client" ? T("Клиент") : T("Выход")}</th>
                      <th scope="col" class="r">
                        ↓
                      </th>
                      <th scope="col" class="r">
                        ↑
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    <For each={whole() || totals().length <= NAMES + 1 ? totals() : totals().slice(0, NAMES)} keyed={(x) => x[0]}>
                      {(x) => (
                        <tr>
                          <td class="ell">
                            <i class={"key s" + slot(x()[0])} />
                            <Show when={x()[0]} fallback={T("остальные")}>
                              <Conns kind={data().by} name={x()[0]} />
                            </Show>
                          </td>
                          <td class="r">{bytes(x()[1][1])}</td>
                          <td class="r">{bytes(x()[1][0])}</td>
                        </tr>
                      )}
                    </For>
                  </tbody>
                </table>
                <Show when={totals().length > NAMES + 1}>
                  <button
                    type="button"
                    class="link small"
                    id="traffic-more"
                    aria-expanded={String(whole())}
                    onClick={() => setWhole(!whole())}
                  >
                    {whole() ? T("свернуть") : T`ещё ${totals().length - NAMES}`}
                  </button>
                </Show>
              </div>
            </div>
          </Show>
        </div>
      </Show>
    </div>
  );
}

/** What the provider says is over (`bad`) or nearly so (`warn`). */
function limits(u) {
  const out = [],
    now = snap.get().now_ms;
  if (u?.expire) {
    const left = u.expire * 1000 - now;
    if (left <= 0) out.push({ kind: "bad", date: true, text: T`истекла ${day(u.expire * 1000)}` });
    else if (left < 3 * DAY) out.push({ kind: "warn", date: true, text: T`закончится ${day(u.expire * 1000)}` });
  }
  if (u?.total) {
    const left = 1 - ((u.upload || 0) + (u.download || 0)) / u.total;
    if (left <= 0) out.push({ kind: "bad", text: T("лимит исчерпан") });
    else if (left < 0.1) out.push({ kind: "warn", text: T`осталось ${Math.max(1, Math.round(left * 100))} % трафика` });
  }
  return out;
}
// Servers of a subscription are its outbounds `<name>/<server>`; a failed download keeps them.
function Subscriptions() {
  const [started, setStarted] = createSignal([]);
  const subs = () => snap.get().subscriptions || [],
    going = (s) => s.updating || started().includes(s.name);
  const servers = (s) => counted(s.servers.length, T("сервер"), T("сервера"), T("серверов"));
  const change = (s) =>
    !s.last
      ? ""
      : [
          s.last.added && (plural(s.last.added, 1, 0, 0) ? T`добавлен ${s.last.added}` : T`добавлено ${s.last.added}`),
          s.last.removed && (plural(s.last.removed, 1, 0, 0) ? T`удалён ${s.last.removed}` : T`удалено ${s.last.removed}`),
        ]
          .filter(Boolean)
          .join(", ") || T("без изменений");
  const update = (name) => async () => {
    const names = name ? [name] : subs().map((s) => s.name),
      end = Date.now() + 60e3;
    setStarted([...started(), ...names]);
    try {
      await api("subscriptions/update", name ? { name } : {});
      let now;
      do {
        await new Promise((ok) => setTimeout(ok, 600));
        now = (await api("subscriptions")).filter((s) => names.includes(s.name));
      } while (now.some((s) => s.updating) && Date.now() < end);
      toast(
        now
          .map((s) => `${s.name}: ${s.updating ? T("ещё загружается") : s.error ? downloadError(s.error) : `${servers(s)}, ${change(s)}`}`)
          .join("; "),
        now.some((s) => s.error && !s.updating),
      );
    } finally {
      setStarted(started().filter((n) => !names.includes(n)));
    }
  };
  return (
    <Show when={subs().length}>
      <div class="card" id="subscriptions-block">
        <header>
          <h3>{T("Подписки")}</h3>
          <span class="sp" />
          <Act own id="update-subscriptions" disabled={demo() || subs().some(going)} busy={T("Обновляется…")} run={update()}>
            {T("Обновить все")}
          </Act>
        </header>
        <div id="subscriptions">
          <table aria-label={T("Подписки")}>
            <thead>
              <tr>
                <th scope="col">{T("Подписка")}</th>
                <th scope="col">{T("Адрес")}</th>
                <th scope="col">{T("Серверы")}</th>
                <th scope="col">{T("Обновлена")}</th>
                <th scope="col">{T("Трафик и срок")}</th>
                <th scope="col">
                  <span class="vh">{T("Действия")}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              <For each={subs()} keyed={(s) => s.name}>
                {(s) => {
                  const skipped = () => [...s().skipped, ...s().dropped],
                    u = () => s().userinfo,
                    state = () => limits(u());
                  return (
                    <tr data-sub-row={s().name} tabindex="-1" class={{ "row-bad": state().some((l) => l.kind === "bad") }}>
                      <td>
                        <b>{s().name}</b> <span class="tag">{s().source === "file" ? T("файл") : "URL"}</span>
                      </td>
                      <td class="mono muted ell" title={s().location}>
                        {s().location}
                      </td>
                      <td>
                        {servers(s())}
                        <Show when={s().last}>
                          <span class="sub">{change(s())}</span>
                        </Show>
                        <Show when={skipped().length}>
                          <details>
                            <summary>
                              {T("Пропущено:")} {skipped().length}
                            </summary>
                            <ul>
                              <For each={skipped()}>
                                {(x) => (
                                  <li>
                                    {visible(x.name)}: {x.reason}
                                  </li>
                                )}
                              </For>
                            </ul>
                          </details>
                        </Show>
                      </td>
                      <td>
                        <Show when={!going(s())} fallback={<span role="status">{T("Обновляется…")}</span>}>
                          <Show
                            when={s().error}
                            fallback={<span class="muted">{s().updated ? dateTime(s().updated * 1000) : T("не загружалась")}</span>}
                          >
                            <span class="bad" title={s().error}>
                              {downloadError(s().error)}
                            </span>
                            <Show when={s().updated}>
                              <span class="since">{T`работают серверы от ${dateTime(s().updated * 1000)}`}</span>
                            </Show>
                          </Show>
                        </Show>
                      </td>
                      <td>
                        <Show when={u()} fallback={<span class="muted">—</span>}>
                          <span class="muted">
                            {bytes((u().upload || 0) + (u().download || 0))}
                            {u().total ? " / " + bytes(u().total) : ""}
                            {u().expire && !state().some((l) => l.date) ? T(" · до ") + day(u().expire * 1000) : ""}
                          </span>
                          <For each={state()} keyed={(l) => l.text}>
                            {(l) => <span class={"limit " + l().kind}>{l().text}</span>}
                          </For>
                        </Show>
                      </td>
                      <td class="r">
                        <Act
                          own
                          attrs={{ "data-subscription": s().name }}
                          label={T`Обновить ${s().name}`}
                          disabled={demo() || going(s())}
                          busy={T("Обновляется…")}
                          run={update(s().name)}
                        >
                          {going(s()) ? T("Обновляется…") : T("Обновить")}
                        </Act>
                      </td>
                    </tr>
                  );
                }}
              </For>
            </tbody>
          </table>
        </div>
      </div>
    </Show>
  );
}

export function Overview() {
  return (
    <Page
      name="overview"
      top={
        <>
          <DemoChip />
          <span class="sp" />
          <PauseButton />
        </>
      }
    >
      <Health />
      <Stats />
      <Tunnels />
      <div class="grid2" id="routing">
        <Groups />
        <RouteCheck />
      </div>
      <Traffic />
      <Subscriptions />
    </Page>
  );
}
