import { For, Show, createEffect, createSignal, onSettled } from "solid-js";
import { T, LANG, setLang } from "./i18n.ts";
import {
  snap,
  view,
  live,
  notice,
  toastBox,
  auth,
  stale,
  busy,
  selectedConn,
  paused,
  togglePause,
  theme,
  cycleTheme,
  logout,
  signedIn,
  demo,
  dirty,
  draft,
  previewed,
  sourceMode,
  unsaved,
  elsewhere,
  run,
  preview,
  ask,
} from "./store.ts";
import { searchers } from "./nav.ts";
import { clock, flag, holds, placeOf } from "./util.ts";
import { leaveForm, maximizeGraph, openConfig } from "./graph.ts";
import { Overview } from "./Overview.tsx";
import { Config, ErrorText, Trial } from "./Config.tsx";
import { Connections } from "./Connections.tsx";
import { Events } from "./Events.tsx";
import { Clients } from "./Clients.tsx";
import { Adblock, filterState } from "./Adblock.tsx";
import { Login } from "./Login.tsx";
import { CopyByHand, ErrorExtras, Modal, Question, dismissNotice, modalOpen } from "./ui/kit.tsx";
import { keepFocus } from "./ui/act.ts";
import { HELP } from "./ui/help.ts";
import type { JSX } from "@solidjs/web";
import type { Lang, Theme, View } from "./types.ts";
import type { Elsewhere } from "./store.ts";

const ICONS: Record<View | "more", () => JSX.Element> = {
  overview: () => (
    <>
      <rect x="3" y="3" width="7" height="7" rx="1.5" />
      <rect x="14" y="3" width="7" height="7" rx="1.5" />
      <rect x="3" y="14" width="7" height="7" rx="1.5" />
      <rect x="14" y="14" width="7" height="7" rx="1.5" />
    </>
  ),
  config: () => (
    <>
      <circle cx="6" cy="6" r="2.5" />
      <circle cx="6" cy="18" r="2.5" />
      <circle cx="18" cy="12" r="2.5" />
      <path d="M8.5 6h3a3 3 0 0 1 3 3M8.5 18h3a3 3 0 0 0 3-3" />
    </>
  ),
  connections: () => <path d="M4 7h13l-3-3M20 17H7l3 3" />,
  adblock: () => <path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z" />,
  events: () => <path d="M5 6h14M5 12h14M5 18h9" />,
  clients: () => (
    <>
      <circle cx="9" cy="8" r="3.5" />
      <path d="M3 20c.5-3.5 3-5.5 6-5.5s5.5 2 6 5.5M16 4.5a3.5 3.5 0 0 1 0 7M18 14.8c1.8.7 3 2.5 3.3 5.2" />
    </>
  ),
  more: () => (
    <>
      <circle cx="5" cy="12" r="1.3" />
      <circle cx="12" cy="12" r="1.3" />
      <circle cx="19" cy="12" r="1.3" />
    </>
  ),
};
export const Icon = (props: { name: View | "more" }): JSX.Element => (
  <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
    {ICONS[props.name]()}
  </svg>
);

export const TITLES: Record<View, string> = {
  overview: T("Обзор"),
  config: T("Конфиг"),
  connections: T("Соединения"),
  adblock: "Adblock",
  events: T("События"),
  clients: T("Клиенты"),
};
const TABS: Array<View> = ["overview", "config", "connections", "adblock", "events", "clients"];

// «Конфиг» opens as it was left, the graph or the YAML; with a draft the graph shows the draft.
export function tab(name: View): void {
  if (name !== "config") {
    maximizeGraph(false);
    view.set(name);
    return;
  }
  openConfig(sourceMode.v);
  if (!sourceMode.v && snap.v && draft.v !== snap.v.source && previewed.v?.source !== draft.v) {
    void run(null, preview);
  }
}

function count(name: View): JSX.Element {
  const s = snap.get();
  if (!s) {
    return "";
  }
  if (name === "connections") {
    return s.total_live || "";
  }
  if (name === "config") {
    const what = s.file_error ? T("файл на диске с ошибкой") : dirty() ? T("черновик изменён") : unsaved() ? T("не записано в файл") : "";
    return (
      what && (
        <span class={["mark", { bad: !!s.file_error }]} title={what}>
          <span aria-hidden="true">●</span>
          <span class="vh">{what}</span>
        </span>
      )
    );
  }
  if (name === "events") {
    return s.errors || "";
  }
  if (name === "adblock") {
    const f = s.adblock && filterState(s.adblock);
    return f && f.kind !== "ok" ? (
      <span class={["mark", { bad: f.kind === "bad" }]} title={f.text}>
        <span aria-hidden="true">●</span>
        <span class="vh">{f.text}</span>
      </span>
    ) : (
      ""
    );
  }
  return "";
}

function Nav(props: { items: Array<View>; horizontal?: boolean }): JSX.Element {
  const keys = (e: KeyboardEvent & { currentTarget: HTMLElement }) => {
    const items = [...e.currentTarget.querySelectorAll<HTMLElement>("[role=tab]")],
      i = placeOf(items, e.target);
    if (i < 0) {
      return;
    }
    const [prev, next] = props.horizontal ? ["ArrowLeft", "ArrowRight"] : ["ArrowUp", "ArrowDown"];
    const target =
      e.key === "Home"
        ? items[0]
        : e.key === "End"
          ? items.at(-1)
          : e.key === prev
            ? items[(i + items.length - 1) % items.length]
            : e.key === next
              ? items[(i + 1) % items.length]
              : null;
    if (!target) {
      return;
    }
    e.preventDefault();
    target.focus();
    target.click();
  };
  return (
    <nav
      class="tabs"
      role="tablist"
      aria-label={T("Разделы")}
      aria-orientation={props.horizontal ? "horizontal" : "vertical"}
      onKeyDown={keys}
    >
      <For each={props.items}>
        {(name) => (
          <button
            type="button"
            role="tab"
            id={"tab-" + name}
            data-tab={name}
            aria-controls={name}
            aria-selected={flag(view.get() === name)}
            tabindex={view.get() === name ? 0 : -1}
            onClick={() => tab(name)}
          >
            <Icon name={name} />
            <span class="label">{TITLES[name]}</span>
            <span class="n">{count(name)}</span>
          </button>
        )}
      </For>
    </nav>
  );
}

const THEME_NAMES: Record<Theme, string> = { system: T("Как в системе"), light: T("Светлая"), dark: T("Тёмная") };
// Another language is a reload, which the text in the form of an object does not outlive.
const changeLang = (lang: Lang) => {
  if (lang !== LANG) {
    leaveForm(() => setLang(lang));
  }
};
export function Prefs(props: { id?: string; sheet?: boolean }): JSX.Element {
  return (
    <div class="prefs" id={props.id}>
      <button
        type="button"
        id={props.sheet || props.id ? undefined : "theme-toggle"}
        class="icon-btn"
        title={T("Тема: ") + THEME_NAMES[theme.get()]}
        aria-label={T("Тема: ") + THEME_NAMES[theme.get()] + T(". Переключить тему")}
        onClick={cycleTheme}
      >
        {theme.get() === "light" ? "☀" : theme.get() === "dark" ? "☾" : "◐"}
      </button>
      <div class="seg" role="group" aria-label={T("Язык")}>
        <button type="button" class={{ on: LANG === "ru" }} aria-pressed={flag(LANG === "ru")} onClick={() => changeLang("ru")}>
          RU
        </button>
        <button type="button" class={{ on: LANG === "en" }} aria-pressed={flag(LANG === "en")} onClick={() => changeLang("en")}>
          EN
        </button>
      </div>
    </div>
  );
}

// The state is announced when it changes; the time beside it is not part of what is announced.
const liveText = () => (live.get().kind === "on" ? (paused.get() ? T("Пауза") : T("Подключён")) : live.get().text);
const liveKind = () => (live.get().kind === "on" && paused.get() ? "paused" : live.get().kind);
const liveTime = () => {
  const { at } = live.get();
  return at ? clock(at) : "";
};
const revision = () => {
  const s = snap.get();
  return s ? T("ревизия ") + String(s.revision).split("-")[0] : "";
};
const version = () => (snap.get()?.version || "").replace(/^ours\s+/, "").split(/\s/)[0];
const Resume = (props: { id?: string }): JSX.Element => (
  <Show when={paused.get() && snap.get()}>
    <button type="button" class="small" id={props.id} onClick={togglePause}>
      ▶ {T("Продолжить")}
    </button>
  </Show>
);
function Live(): JSX.Element {
  return (
    <>
      <span id="live" class={liveKind()}>
        <span class="dot" />
        <span role="status">{liveText()}</span>
        <time title={T("Время данных на странице")}>{liveTime()}</time>
      </span>
      <Resume id="resume" />
    </>
  );
}
// On a narrow screen the side panel is hidden: the state of the link shows here.
function TopLive(): JSX.Element {
  return (
    <span class={["top-live", liveKind()]} title={[liveText(), liveTime(), revision()].filter(Boolean).join(" · ")}>
      <Resume />
      <span class="dot" />
      <Show when={liveKind() !== "on"}>
        <time title={T("Время данных на странице")}>{liveTime()}</time>
      </Show>
      <span class="vh">{liveText()}</span>
    </span>
  );
}

export function PauseButton(): JSX.Element {
  return (
    <button
      type="button"
      data-pause
      class="ghost"
      aria-pressed={flag(paused.get())}
      title={T("Приостановить обновление")}
      onClick={togglePause}
    >
      {paused.get() ? "▶ " + T("Продолжить") : "❚❚ " + T("Пауза")}
    </button>
  );
}
export const DemoChip = (): JSX.Element => (
  <Show when={demo()}>
    <span
      class="status warn demo-chip"
      title={T("10 синтетических соединений. Трассы рассчитаны explain; изменения не применяются к прокси.")}
    >
      {T("Демо")}
    </span>
  </Show>
);

// What closes may hold the focus.
const closing = (close: () => void) => () => {
  const back = keepFocus();
  close();
  back();
};
const closeNotice = closing(dismissNotice),
  closeToast = closing(() => toastBox.set(null));

export function Notice(): JSX.Element {
  return (
    <Show when={notice.get()}>
      {(n) => (
        <div id="notice" role="alert" class={["alert", n().neutral || n().kind === "warn" ? "warn" : "bad"]}>
          <div class="alert-text">
            <ErrorText error={n()} />
            <ErrorExtras error={n()} />
          </div>
          <Show when={!n().lost}>
            <button type="button" class="x" aria-label={T("Закрыть сообщение")} onClick={closeNotice}>
              ✕
            </button>
          </Show>
        </div>
      )}
    </Show>
  );
}

function Help(props: { name: View }): JSX.Element {
  const [open, setOpen] = createSignal(false);
  return (
    <>
      <button type="button" class="ghost help" data-help={props.name} onClick={() => setOpen(true)}>
        {T("Справка")}
      </button>
      <Show when={open()}>
        <Modal title={T("Справка") + " · " + TITLES[props.name]} onClose={() => setOpen(false)}>
          <For each={HELP[props.name].text}>{(p) => <p>{p}</p>}</For>
          <p>
            <a href={HELP[props.name].doc} target="_blank" rel="noreferrer">
              {T("Подробнее — в документации")}
            </a>
          </p>
        </Modal>
      </Show>
    </>
  );
}

// A section: its title and actions on one line, then its content.
export function Page(props: { name: View; class?: string; top?: JSX.Element; children: JSX.Element }): JSX.Element {
  return (
    <section
      id={props.name}
      class={["view", props.class]}
      role="tabpanel"
      aria-labelledby={"tab-" + props.name}
      hidden={view.get() !== props.name}
    >
      <header class="top">
        <Logo mark />
        <h2 tabindex="-1">{TITLES[props.name]}</h2>
        {props.top || <span class="sp" />}
        <Help name={props.name} />
        <TopLive />
      </header>
      <div class="body">
        <Show when={view.get() === props.name && !auth.get()}>
          <Notice />
        </Show>
        <Show when={view.get() === props.name && props.name !== "config" && snap.get()?.confirm}>
          <Trial class="float" />
        </Show>
        {props.children}
      </div>
    </section>
  );
}

// The mark is the word's first letter: the same drawing, cut by the view box.
export function Logo(props: { mark?: boolean }): JSX.Element {
  return (
    <svg
      class="logo"
      viewBox={props.mark ? "1 1 58 58" : "1 1 221 58"}
      role="img"
      aria-label={props.mark ? undefined : "ours"}
      aria-hidden={props.mark ? "true" : undefined}
    >
      <path d="M30.73 13.17 19.52 1.1h23.02l15.71 15.71-12.04 7.61Zm16.36 13.29L58.9 19v23.54L43.68 57.76l-2.55-12.94Zm-8 19.39 2.57 13.05H18.34l2.57-13.05Zm-20.4-.11-2.37 12.02-13.4-13.4Zm-.24-2.23L1.1 41.99V19l11.81 7.46Zm-4.66-19.09L1.75 16.81 16.97 1.58l11.38 12.26ZM68.1 1.1h13.8v40.04l-13.8 3.45Zm1.05 45.5 12.58-3.15-1.57 14.15Zm14.83-3.5h22.04l1.75 15.8H82.23Zm24.12-42h13.8v44.44L109.84 57.6l-1.74-15.66Zm23.82 12.54L144.46 1.1h7.57l1.79 14.3-7.88 4.37Zm-.82 2.04 13.8 6.04V58.9h-13.8ZM154.25 1.1h6.27l10.23 11.17-1.51 4.52-13.25-1.77Zm51.49 0h14.01l-1.73 13.85-18.34.87Zm-12.28 0h9.9l-6.23 15.11-17.03 8.97V14.46Zm-12.27 25.99 16.76-8.82 22.86 14.64-16.76 8.82Zm40.71 7.73v10.72L208.54 58.9h-9.9l6.23-15.11ZM196.26 58.9h-14.01l1.73-13.85 18.34-.87Z" />
      <path class="core" d="m30 18.6 11.79 8.57-4.5 13.86H22.71l-4.5-13.86Z" />
    </svg>
  );
}

// The draft is forgotten with the token, so it is asked first.
async function leave() {
  if (dirty() && !(await ask({ title: T("Выйти?"), text: T("Черновик не применён и пропадёт."), ok: T("Выйти"), danger: true }))) {
    return;
  }
  logout();
}
const Exit = (props: { sheet?: boolean }): JSX.Element => (
  <Show when={snap.get() && !demo() && !auth.get() && signedIn()}>
    <button
      type="button"
      id={props.sheet ? "sheet-logout" : "logout"}
      class="ghost"
      title={T("Забыть вход в этой вкладке")}
      onClick={() => void leave()}
    >
      {T("Выйти")}
    </button>
  </Show>
);

const [sheet, setSheet] = createSignal(false);
function MobileBar(): JSX.Element {
  const first = TABS.slice(0, 4),
    rest = TABS.slice(4);
  let more: HTMLButtonElement | undefined;
  const go = (name: View) => {
    setSheet(false);
    tab(name);
  };
  const close = () => {
    setSheet(false);
    more?.focus();
  };
  const keys = (e: KeyboardEvent & { currentTarget: HTMLElement }) => {
    if (e.key === "Escape") {
      e.preventDefault();
      close();
      return;
    }
    const items = [...e.currentTarget.querySelectorAll("button")],
      i = placeOf(items, document.activeElement);
    const step = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
    if (!step) {
      return;
    }
    e.preventDefault();
    items[(i + step + items.length) % items.length]?.focus();
  };
  return (
    <div class="mobile">
      <Show when={sheet()}>
        <div class="backdrop" onClick={() => setSheet(false)} />
        <div
          class="sheet"
          role="menu"
          ref={(el) => requestAnimationFrame(() => el.querySelector("button")?.focus())}
          onKeyDown={keys}
          onFocusOut={(e) => {
            if (!holds(e.currentTarget, e.relatedTarget) && e.relatedTarget !== more) {
              setSheet(false);
            }
          }}
        >
          <For each={rest}>
            {(name) => (
              <button type="button" role="menuitem" class={{ on: view.get() === name }} onClick={() => go(name)}>
                <Icon name={name} />
                {TITLES[name]}
                <span class="n">{count(name)}</span>
              </button>
            )}
          </For>
          <Prefs sheet />
          <div class="sheet-foot">
            <span class="rev">
              {version()} · {revision()}
            </span>
            <Exit sheet />
          </div>
        </div>
      </Show>
      <nav class="tabbar" aria-label={T("Разделы")}>
        <For each={first}>
          {(name) => (
            <button
              type="button"
              class={{ on: view.get() === name }}
              aria-current={view.get() === name ? "page" : undefined}
              onClick={() => go(name)}
            >
              <Icon name={name} />
              <span>{TITLES[name]}</span>
              <span class="n">{name === "config" || name === "adblock" ? count(name) : ""}</span>
            </button>
          )}
        </For>
        <button
          type="button"
          ref={(el) => (more = el)}
          class={{ on: rest.includes(view.get()) }}
          aria-haspopup="menu"
          aria-expanded={flag(sheet())}
          onClick={() => setSheet(!sheet())}
        >
          <Icon name="more" />
          <span>{T("Ещё")}</span>
        </button>
      </nav>
    </div>
  );
}

// Above what is pinned to the bottom of the window: the draft bar and the sections of a phone.
function Toast(): JSX.Element {
  const [lift, setLift] = createSignal(16),
    [aside, setAside] = createSignal(16);
  const place = () => {
    // Beside the details of a connection, whose last button stands in the same corner.
    const card = document.querySelector(".split #connection-detail")?.getBoundingClientRect();
    setAside(card && card.right > innerWidth - 60 && card.bottom > innerHeight - 90 ? innerWidth - card.left + 10 : 16);
    const own = document.getElementById("toast")?.offsetHeight || 60,
      bars = [...document.querySelectorAll("#draft-bar,.tabbar,.sheet")]
        .flatMap((e) => (e.checkVisibility() ? [e.getBoundingClientRect()] : []))
        .sort((a, b) => b.bottom - a.bottom);
    let bottom = innerHeight - 16;
    for (const r of bars) {
      if (r.top < bottom && r.bottom > bottom - own) {
        bottom = r.top - 10;
      }
    }
    setLift(innerHeight - bottom);
  };
  createEffect(
    () => [toastBox.get(), view.get(), draft.get(), selectedConn.get(), sheet()],
    ([t]) => {
      if (t) {
        requestAnimationFrame(place);
      }
    },
  );
  onSettled(() => {
    addEventListener("resize", place);
    addEventListener("scroll", place, true);
    return () => {
      removeEventListener("resize", place);
      removeEventListener("scroll", place, true);
    };
  });
  return (
    <Show when={toastBox.get()}>
      {(t) => (
        <div id="toast" class={{ bad: t().bad }} style={{ bottom: lift() + "px", right: aside() + "px" }} onClick={closeToast}>
          <span role="status">{t().text}</span>
          <Show when={t().action}>
            {(a) => (
              <button
                type="button"
                class="small"
                onClick={(e) => {
                  e.stopPropagation();
                  const { run } = a();
                  toastBox.set(null);
                  void run();
                }}
              >
                {a().label}
              </button>
            )}
          </Show>
          <button type="button" class="x" aria-label={T("Закрыть сообщение")}>
            ✕
          </button>
        </div>
      )}
    </Show>
  );
}

// What was pressed may be gone with the section it stood in: the focus goes to the title of the new one.
const landed = () =>
  requestAnimationFrame(() => {
    const now = document.activeElement;
    if (snap.v && !modalOpen() && (!now || now === document.body || !now.checkVisibility())) {
      document.querySelector<HTMLElement>(".view:not([hidden]) h2")?.focus({ preventScroll: true });
    }
  });

// After `admin.listen` changed, this page has nobody to ask: it says where to go.
function NewAddress(props: { to: Elsewhere }): JSX.Element {
  const base = () => `http://${props.to.listen}/`;
  return (
    <div class="login over" id="elsewhere">
      <div class="card" role="alert">
        <h3>{T("Панель переехала")}</h3>
        <p>
          {T("Адрес изменён в конфиге. Процесс работает; откройте панель по новому адресу:")} <code>{base()}</code>
        </p>
        <Show when={props.to.trial}>
          <p>{T("Там же нажмите «Оставить»: без этого через минуту вернётся прежняя версия, и панель снова откроется здесь.")}</p>
        </Show>
        <div class="actions">
          <button type="button" class="primary" onClick={() => location.assign(base() + (props.to.token && "#token=" + props.to.token))}>
            {T("Открыть")}
          </button>
        </div>
      </div>
    </div>
  );
}

const typing = (el: EventTarget | null) => el instanceof Element && el.matches("input,textarea,select,[contenteditable]");
addEventListener("keydown", (e) => {
  if (e.key === "Escape" && toastBox.v && !e.defaultPrevented) {
    closeToast();
    return;
  }
  if (!snap.v || modalOpen() || e.altKey) {
    return;
  }
  if (e.key === "/" && !e.ctrlKey && !e.metaKey && !typing(e.target)) {
    const page = document.getElementById(view.v),
      field = [...(page?.querySelectorAll<HTMLElement>("[data-search]") || [])].find((x) => x.checkVisibility());
    const search = searchers[view.v];
    e.preventDefault();
    if (field) {
      field.focus();
    } else if (search) {
      void search();
    } else {
      [...(page?.querySelectorAll<HTMLElement>(".body input:not([type=checkbox])") || [])].find((x) => x.checkVisibility())?.focus();
    }
  }
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && view.v === "config" && draft.v !== snap.v.source) {
    e.preventDefault();
    void run(document.getElementById("preview"), preview);
  }
});

export function App(): JSX.Element {
  createEffect(
    () => view.get(),
    (_, was) => {
      if (was) {
        landed();
      }
    },
  );
  // The sign-in and the card of a new address go by themselves when a trial ends.
  createEffect(
    () => !auth.get() && !elsewhere.get(),
    (here, was) => {
      if (here && was === false) {
        landed();
      }
    },
  );
  onSettled(() => {
    addEventListener("popstate", landed);
    return () => removeEventListener("popstate", landed);
  });
  return (
    <>
      <div class={["app", { signin: !snap.get() }]}>
        <aside>
          <div class="brand">
            <Logo />
            <span class="ver" title={snap.get()?.version}>
              {version()}
            </span>
          </div>
          <Show when={snap.get()}>
            <Nav items={TABS} />
          </Show>
          <div class="foot">
            <Exit />
            <Live />
            <span id="revision" class="rev">
              {revision()}
            </span>
            <Prefs />
          </div>
        </aside>
        <main class={{ stale: stale.get() }} aria-busy={busy.get() ? "true" : undefined}>
          <Show when={snap.get()} fallback={<Login />}>
            <Show when={auth.get()}>
              <Login />
            </Show>
            <Show when={elsewhere.get()}>{(to) => <NewAddress to={to()} />}</Show>
            <Overview />
            <Config />
            <Connections />
            <Adblock />
            <Events />
            <Clients />
          </Show>
        </main>
      </div>
      <Show when={snap.get()}>
        <MobileBar />
      </Show>
      <Toast />
      <Question />
      <CopyByHand />
    </>
  );
}
