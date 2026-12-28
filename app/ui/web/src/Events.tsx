import { For, Show, createMemo, createSignal, flush } from "solid-js";
import { T } from "./i18n.ts";
import { offline, snap, view } from "./store.ts";
import { clock, dateTime, num, visible, sure, flag } from "./util.ts";
import * as nav from "./nav.ts";
import { Fresh } from "./ui/kit.tsx";
import { ruleBoth } from "./trace.ts";
import { Page, PauseButton, tab } from "./App.tsx";
import { showConnection } from "./Connections.tsx";
import { startOn, steady, toStart } from "./steady.ts";
import type { JSX } from "@solidjs/web";
import type { LogEvent } from "./types.ts";

const LEVELS = [
  ["", T("Все")],
  ["ERROR", T("Ошибки")],
  ["WARN", T("Предупреждения")],
  ["INFO", T("Инфо")],
  ["DEBUG", T("Отладка")],
];
const KEPT = T("Ошибки и предупреждения хранятся дольше обычных записей.");
const [level, setLevel] = createSignal("", { ownedWrite: true });
const [filter, setFilter] = createSignal("", { ownedWrite: true });
nav.place("events", {
  read: () => ({ params: { q: filter(), level: level() } }),
  write: (p) => {
    setFilter(p.params.get("q") || "");
    setLevel(LEVELS.some(([k]) => k === p.params.get("level")) ? (p.params.get("level") ?? "") : "");
    flush();
  },
});

export function eventFilter(id: string): void {
  setLevel("");
  setFilter("[" + id + "]");
  tab("events");
}

// `[id]` opens the connection; one the tracker no longer holds opens none.
function Message(props: { e: LogEvent }): JSX.Element {
  const m = () => /^\[(\d+)\](.*)$/s.exec(props.e.message);
  const rule = () => /rejected by rule\[(\d+)\]/.exec(props.e.message);
  return (
    <>
      <Show when={m()} fallback={visible(props.e.message)}>
        {(found) => (
          <>
            <button type="button" class="link mono" data-conn={found()[1]} onClick={() => showConnection(found()[1])}>
              [{found()[1]}]
            </button>
            {visible(found()[2])}
          </>
        )}
      </Show>
      <Show when={props.e.yaml !== undefined && rule()}>
        {(found) => <span class="muted"> · {ruleBoth({ index: found()[1], yaml: props.e.yaml })}</span>}
      </Show>
    </>
  );
}

export function Events(): JSX.Element {
  let box!: HTMLDivElement;
  const asked = () => level() + " " + filter().trim().toLowerCase();
  const found = createMemo(() => {
    if (view.get() !== "events") {
      return [];
    }
    const l = level(),
      f = filter().trim().toLowerCase();
    return sure(snap.get()).events.filter(
      (e) => (!l || e.level === l) && (!f || e.message.toLowerCase().includes(f) || visible(e.message).toLowerCase().includes(f)),
    );
  });
  const { list, fresh, take } = steady({ rows: found, by: asked, boxes: () => [box] });
  startOn(asked, () => box);
  const reset = () => {
    setLevel("");
    setFilter("");
    flush();
    nav.moved();
    document.getElementById("event-filter")?.focus();
  };
  const showFresh = () => {
    const keyboard = document.activeElement?.closest(".fresh-slot");
    take();
    flush();
    toStart(box);
    if (keyboard) {
      (box.querySelector<HTMLElement>("[data-conn]") || document.getElementById("event-filter"))?.focus({ preventScroll: true });
    }
  };
  const total = () => sure(snap.get()).events.length;
  return (
    <Page
      name="events"
      top={
        <>
          <span class="sp" />
          <PauseButton />
        </>
      }
    >
      <div class="bar">
        <div class="seg scroll" role="group" id="event-level" aria-label={T("Уровень")}>
          <For each={LEVELS}>
            {([k, name]) => (
              <button
                type="button"
                data-level={k}
                title={k === "ERROR" || k === "WARN" ? KEPT : undefined}
                class={{ on: level() === k }}
                aria-pressed={flag(level() === k)}
                onClick={() => {
                  setLevel(k);
                  flush();
                  nav.moved();
                }}
              >
                {name}
              </button>
            )}
          </For>
        </div>
        <label class="search">
          <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
            <circle cx="11" cy="11" r="6.5" />
            <path d="M16 16l4 4" />
          </svg>
          <input
            id="event-filter"
            data-search
            type="search"
            aria-label={T("Поиск")}
            placeholder={T("ID соединения, сайт, тег, ошибка")}
            value={filter()}
            onInput={(e) => {
              setFilter(e.currentTarget.value);
              flush();
              nav.moved();
            }}
          />
        </label>
        <span id="event-count" class="muted">
          {!sure(snap.get()).loaded?.events ? "" : found().length < total() ? T`${num(found().length)} из ${num(total())}` : num(total())}
        </span>
      </div>
      <div class="event-list" ref={(el) => (box = el)}>
        <div class="fresh-slot">
          <Fresh count={fresh()} onClick={showFresh} />
        </div>
        <div id="event-rows" class="card">
          <For
            each={list()}
            keyed={(e) => e.id}
            fallback={
              <Show
                when={sure(snap.get()).loaded?.events}
                fallback={<p class="empty">{offline() ? T("Связи нет. Данные появятся сами, когда она вернётся.") : T("Загрузка…")}</p>}
              >
                <Show when={total()} fallback={<p class="empty">{T("Событий ещё не было.")}</p>}>
                  <div class="empty">
                    <p>{T("Событий по этому фильтру нет.")}</p>
                    <div class="actions">
                      <button type="button" onClick={reset}>
                        {T("Сбросить")}
                      </button>
                    </div>
                  </div>
                </Show>
              </Show>
            }
          >
            {(e) => {
              const t = new Date(e().time_ms);
              return (
                <div class={["event", { bad: e().level === "ERROR", warn: e().level === "WARN" }]}>
                  <Show when={e().time_ms} fallback={<span />}>
                    <time datetime={t.toISOString()} title={dateTime(t)}>
                      {clock(t)}
                    </time>
                  </Show>
                  <span class={["lvl", { bad: e().level === "ERROR", warn: e().level === "WARN" }]}>{e().level}</span>
                  <span class="message mono">
                    <Message e={e()} />
                  </span>
                </div>
              );
            }}
          </For>
        </div>
      </div>
    </Page>
  );
}
