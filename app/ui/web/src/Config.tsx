import { For, Show, createEffect, createMemo, createSignal, flush, onSettled } from "solid-js";
import { T, counted } from "./i18n.ts";
import {
  snap,
  draft,
  view,
  box,
  auth,
  busy,
  elsewhere,
  paused,
  refresh,
  draftBase,
  draftBases,
  saveAction,
  sourceMode,
  previewed,
  previewView,
  serverNow,
  undoLog,
  demo,
  dirty,
  offline,
  canApply,
  api,
  ask,
  toast,
  preview,
  apply,
  editDraft,
  setDraft,
  syncDraft,
  undoDraft,
  resetDraft,
  run,
  saveToFile,
  unsaved,
} from "./store.ts";
import { bytes, download, esc, visible, flag, closest, problemOf, readJson, sure, placeOf } from "./util.ts";
import { tab as kept } from "./persist.ts";
import { openConfig } from "./graph.ts";
import { Act, Copy, ErrorExtras, Hint, Modal, locked, setYamlOpener } from "./ui/kit.tsx";
import { editorKeys, lineOf, pathKeys, sections } from "./yaml-edit.ts";
import { diff, parts, undone } from "./diff.ts";
import type { Part, Row as DiffRow, Undone } from "./diff.ts";
import { ink, inked } from "./yaml-ink.ts";
import { YamlInk } from "./ui/yaml.tsx";
import { GraphView } from "./Graph.tsx";
import { AddMenu } from "./Add.tsx";
import { Page, tab } from "./App.tsx";
import type { JSX } from "@solidjs/web";
import type { AdminChange as Change, Applied, Message, PeopleChange, Person, Place, PreviewAnswer, Problem, Snapshot } from "./types.ts";
import type { PreviewState, Timer } from "./store.ts";

const LINE = 20.625,
  CHECK_AFTER = 1500,
  CHECK_MOST = 64 * 1024,
  TRIAL = 60;

// The line a jump led to, until the text is touched, and the line the cursor is on.
const target = box(0),
  caret = box(1);

// The cursor on a line and column of the draft, as an error names them.
export function gotoSource(line: number, column: number): void {
  openConfig(true);
  const t = document.querySelector<HTMLTextAreaElement>("textarea#source");
  if (!t) {
    return;
  }
  const lines = t.value.split("\n"),
    at = lines.slice(0, line - 1).reduce((n, l) => n + l.length + 1, 0) + Math.min(column - 1, (lines[line - 1] || "").length);
  t.focus({ preventScroll: true });
  t.setSelectionRange(at, at);
  t.scrollTop = Math.max(0, (line - 1) * LINE - t.clientHeight / 3);
  target.set(line);
  caret.set(line);
  flush();
  // The field is taller than what the bars leave of the window: the line is brought into view, not the field.
  requestAnimationFrame(() => document.getElementById("source-line")?.scrollIntoView({ block: "nearest" }));
}

/** Opens the YAML at an object («groups.auto», «route.rules[3]») or at `{ line, column }`. */
export async function openYamlAt(place: string | Place): Promise<void> {
  if (typeof place !== "string") {
    gotoSource(place.line, place.column);
    return;
  }
  openConfig(true);
  const source = draft.v,
    at = await api<Place>("locate", { source, path: pathKeys(place) }).catch(() => null);
  if (view.v !== "config" || !sourceMode.v || draft.v !== source) {
    return;
  }
  if (at) {
    gotoSource(at.line, at.column);
    return;
  }
  // With a mistake in the draft its objects are not known, the sections still are.
  gotoSource(sections(draft.v).find((s) => s.name === pathKeys(place)[0])?.line || 1, 1);
  toast(T`В черновике не нашлось места ${place}: показан его раздел`);
}
setYamlOpener(openYamlAt);

// An error with a position, as text with a link to that place in the editor.
export function ErrorText(props: { error: Message }): JSX.Element {
  const e = () => props.error,
    at = () => {
      const { line, column } = props.error;
      return line !== undefined && column !== undefined && { line, column };
    };
  return (
    <Show when={at()} fallback={e().message}>
      {(place) => (
        <>
          {T("Ошибка в конфиге,")}{" "}
          <button
            type="button"
            class="link"
            data-line={place().line}
            data-column={place().column}
            onClick={() => gotoSource(place().line, place().column)}
          >
            {T("строка")} {place().line}
            {T(", столбец")} {place().column}
          </button>
          : {e().detail}
        </>
      )}
    </Show>
  );
}

type Checked = {
  pending?: boolean;
  error?: Problem;
  text?: string;
  result?: PreviewAnswer;
  parts?: Array<Part>;
  count?: [added: number, removed: number];
  undone?: Undone;
};
// The result on screen stays while the next check goes: `{ result, parts, count, undone }` or `{ error }`, with `pending`.
const shown = box<Checked | null>(null);
let asked = false,
  flight: Promise<void> | null = null,
  timer: Timer,
  sent = "";
// One check at a time: the button waits for the one that started by itself.
async function check() {
  while (flight) {
    await flight.catch(() => {});
  }
  flight = preview();
  try {
    await flight;
  } finally {
    flight = null;
  }
}
const bigText = () => T`Конфиг большой (${bytes(draft.get().length)}): проверка только по кнопке`;
const tooBig = () => draft.get().length > CHECK_MOST;
// An error of a text that is not checked again by itself: its line may be another one by now.
const outdated = () => tooBig() && !!shown.get()?.error && shown.get()?.text !== draft.get();
function checkSoon() {
  clearTimeout(timer);
  timer = setTimeout(() => void checkNow(), CHECK_AFTER);
}
async function checkNow() {
  if (!snap.v || demo() || auth.v) {
    return;
  }
  if (draft.v === snap.v.source) {
    if (previewView.v && !busy.v) {
      void syncDraft();
    }
    return;
  }
  if (draft.v.length > CHECK_MOST || canApply()) {
    return;
  }
  if (flight || busy.v || offline()) {
    checkSoon();
    return;
  }
  // A refusal of the text is a result, also one without a place; a lost answer is not, and the next edit asks again.
  await check().catch((error: unknown) => {
    if (!(error instanceof Error) || !("raw" in error) || problemOf(error).slow) {
      previewView.set(null);
    }
  });
}
function showResult(v: PreviewState | null) {
  if (v?.pending) {
    sent = draft.v;
    shown.set({ ...shown.v, pending: true });
    return;
  }
  const byHand = asked;
  asked = false;
  if (!v?.result) {
    shown.set(v && { ...v, text: sent });
    return;
  }
  // A step back brings the draft to what it was started from then.
  const start = draftBase(),
    from = texts.get(start);
  if (!base?.own && from !== undefined) {
    base = { revision: start, text: from };
  }
  const text = previewed.v?.source ?? draft.v,
    active = sure(snap.v).source,
    rows = diff(active, text),
    was = ink(active),
    will = ink(text),
    since = base?.own ? base.revision : draftBase();
  shown.set({
    result: v.result,
    text,
    parts: parts(rows.map(([s, , o, n]): DiffRow => [s, s === "-" ? was[Number(o) - 1] : will[Number(n) - 1], o, n])),
    count: [rows.filter((r) => r[0] === "+").length, rows.filter((r) => r[0] === "-").length],
    undone:
      since === null || since === snap.v?.revision
        ? { lost: [], back: [] }
        : undone(base?.revision === since ? (base?.text ?? null) : null, active, text),
  });
  if (byHand) {
    requestAnimationFrame(showDetails);
  }
}
const showDetails = () => document.getElementById("preview-result")?.scrollIntoView({ block: "nearest" });

// The text the draft was started from: with it a change made elsewhere is told from the draft's own.
const BASE = "ours-draft-base";
type Base = { revision: string | null | undefined; text: string; own?: boolean };
// `own` — it was moved to a version the user went back to: that is nobody else's change.
let base: Base | null = null,
  fromTab = false,
  returned: string | null = null;
// The texts of the revisions that a step back may lead to.
const texts = new Map<string | null | undefined, string>();
try {
  base = readJson<Base | null>(kept.get(BASE) ?? "null");
  fromTab = !!base;
  if (base) {
    texts.set(base.revision, base.text);
  }
} catch {
  // Without it a change made elsewhere is told by the lines alone.
}
addEventListener("pagehide", () => {
  if (!snap.v) {
    return;
  }
  if (base && draft.v !== snap.v.source) {
    kept.set(BASE, JSON.stringify(base));
  } else {
    kept.del(BASE);
  }
});
const rebase = (s: Snapshot) => {
  base = { revision: s.revision, text: s.source, own: true };
};
function keepBase(s: Snapshot) {
  texts.set(s.revision, s.source);
  const needed = new Set([s.revision, ...draftBases()]);
  for (const revision of texts.keys()) {
    if (!needed.has(revision)) {
      texts.delete(revision);
    }
  }
  // The first snapshot comes before the draft of the last visit is back.
  if (fromTab) {
    fromTab = false;
    return;
  }
  const since = draftBase();
  if (since === null || since === s.revision) {
    base = { revision: s.revision, text: s.source };
  } else if (s.revision === returned) {
    rebase(s);
  }
}

// A version applied on trial comes back to the draft when the one before it, `settled`, returns.
// Kept from its start: the page may be gone, or read again before its first answer, when it ends.
const ON_TRIAL = "ours-trial";
type OnTrial = { text: string; revision: string };
let trial: OnTrial | null = null,
  settled: string | null = null;
try {
  const was = readJson<{ trial: OnTrial | null; settled: string | null } | null>(kept.get(ON_TRIAL) ?? "null");
  trial = was?.trial ?? null;
  settled = was?.settled ?? null;
} catch {
  // Nothing was on trial.
}
function followTrial(s: Snapshot) {
  if (s.confirm) {
    if (trial?.revision === s.revision && trial.text === s.source) {
      return;
    }
    trial = { text: s.source, revision: s.revision };
    kept.set(ON_TRIAL, JSON.stringify({ trial, settled }));
    return;
  }
  const was: OnTrial | null = trial,
    before = settled;
  trial = null;
  settled = s.source;
  kept.del(ON_TRIAL);
  if (!was || s.revision === was.revision || s.source !== before || s.source === was.text) {
    return;
  }
  rebase(s);
  if (draft.v === s.source) {
    setDraft(was.text);
  }
  toast(T("Вернулась прежняя версия; ваша правка — в черновике"));
}

const touched = (e: KeyboardEvent | PointerEvent) => {
  if (!("key" in e && ["Control", "Shift", "Alt", "Meta"].includes(e.key))) {
    target.set(0);
  }
};

// The editor does not wrap lines, so each number stands by its line.
function SourceView(): JSX.Element {
  let lines!: HTMLPreElement, text!: HTMLTextAreaElement, editor!: HTMLDivElement, bar!: HTMLDivElement;
  // The place in the text outlives a reload, as the draft does.
  const PLACE = "ours-yaml-place",
    keys = editorKeys();
  onSettled(() => {
    let place = { at: 0, top: 0 };
    try {
      place = readJson<typeof place | null>(kept.get(PLACE) ?? "null") || place;
    } catch {
      // The beginning will do.
    }
    requestAnimationFrame(() => {
      text.setSelectionRange(place.at, place.at);
      text.scrollTop = place.top;
      follow();
    });
    const keep = () => kept.set(PLACE, JSON.stringify({ at: text.selectionStart, top: text.scrollTop }));
    addEventListener("pagehide", keep);
    return () => removeEventListener("pagehide", keep);
  });
  // A hidden field forgets how far it was scrolled.
  let top = 0;
  createEffect(
    () => [view.get(), sourceMode.get()] as const,
    ([v, on]) => {
      if (v === "config" && on) {
        requestAnimationFrame(() => {
          if (Math.abs(text.scrollTop - top) > 1) {
            text.scrollTop = top;
          }
        });
      }
    },
  );
  const follow = () => {
    const n = lineOf(text.value, text.selectionStart);
    if (n !== caret.v) {
      caret.set(n);
    }
  };
  const count = createMemo(() => draft.get().split("\n").length),
    all = createMemo(() => sections(draft.get()));
  const wrong = () => {
    const n = shown.get()?.error?.line;
    return n && n <= count() && !outdated() ? n : 0;
  };
  const numbers = (from: number, to: number) => Array.from({ length: Math.max(0, to - from + 1) }, (_, i) => i + from).join("\n");
  const here = createMemo(() => all().findLast((s) => s.line <= caret.get())?.name);
  createEffect(here, () => {
    const b = bar.querySelector<HTMLElement>("[aria-current]");
    if (b) {
      bar.scrollLeft = b.offsetLeft - bar.clientWidth / 2 + b.offsetWidth / 2;
    }
  });
  const walk = (e: KeyboardEvent) => {
    const items = [...bar.querySelectorAll("button")],
      i = placeOf(items, e.target),
      steps: Record<string, number | undefined> = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: items.length - 1 },
      next = steps[e.key];
    if (next === undefined || i < 0) {
      return;
    }
    e.preventDefault();
    items[(next + items.length) % items.length].focus();
  };
  return (
    <div id="source-view" hidden={!sourceMode.get()}>
      <div class="yaml-sections" id="yaml-sections" role="toolbar" aria-label={T("Разделы YAML")} ref={(el) => (bar = el)} onKeyDown={walk}>
        <For each={all()} keyed={(s) => s.name}>
          {(s) => (
            <button
              type="button"
              class="small"
              data-section={s().name}
              aria-current={here() === s().name ? "true" : undefined}
              tabindex={(here() || all()[0]?.name) === s().name ? 0 : -1}
              onClick={() => gotoSource(s().line, 1)}
            >
              {s().name}
            </button>
          )}
        </For>
      </div>
      <div class="editor" ref={(el) => (editor = el)}>
        <pre class="lines" aria-hidden="true" ref={(el) => (lines = el)}>
          {numbers(1, (wrong() || count() + 1) - 1)}
          {wrong() ? "\n".repeat(wrong() > 1 ? 1 : 0) : ""}
          <Show when={wrong()}>
            <b id="wrong-line">{wrong()}</b>
          </Show>
          {wrong() && wrong() < count() ? "\n" + numbers(wrong() + 1, count()) : ""}
        </pre>
        <Show when={target.get()}>
          <div id="source-line" class="source-line" style={{ "--line": target.get() - 1 }} />
        </Show>
        <textarea
          id="source"
          ref={(el) => (text = el)}
          aria-label={T("Конфигурация YAML")}
          aria-describedby="yaml-note"
          aria-invalid={wrong() ? "true" : undefined}
          spellcheck={false}
          autocapitalize="off"
          wrap="off"
          readonly={demo()}
          value={draft.get()}
          onInput={(e) => {
            editDraft(e.currentTarget.value);
            follow();
          }}
          onKeyDown={(e) => {
            touched(e);
            keys(e);
          }}
          onKeyUp={follow}
          onPointerDown={touched}
          onClick={follow}
          onScroll={(e) => {
            const t = e.currentTarget;
            lines.scrollTop = t.scrollTop;
            editor.style.setProperty("--scroll", t.scrollTop + "px");
            if (t.clientHeight) {
              top = t.scrollTop;
            }
          }}
        />
        <YamlInk text={draft.get()} />
      </div>
      <p id="yaml-note" class="muted small">
        {tooBig() ? bigText() : T("Проверяется через 1,5 с после ввода")}
        <span class="keys"> · {T("Tab — отступ; Esc, затем Tab — выйти из поля")}</span>
      </p>
    </div>
  );
}

const CHANGES: Record<string, string> = {
  added: T("добавлен"),
  removed: T("удалён"),
  updated: T("изменён"),
  dependency: T("изменились зависимости"),
};
const PLAN_ACTIONS: Record<string, string> = {
  keep: T("сохранить"),
  close: T("закрыть"),
  "close TCP": T("закрыть (TCP)"),
  "reroute UDP": T("перенаправить (UDP)"),
};
const WHY: Record<string, string> = {
  inbound: T("вход пересобирается"),
  user: T("пользователь убран, отключён или с новым ключом"),
  outbound: T("выход изменён или удалён"),
  rule: T("подходят под новый отказ"),
  policy: T("так задано в reload"),
};

const nobody = (a: Change) => a.to.users.length > 0 && !a.to.users.some((u) => u.role === "admin");
/** What a change of `admin` does to the way into the panel. */
function AdminChange(props: { change: Change }): JSX.Element {
  const a = () => props.change,
    names = (fn: (u: Change["to"]["users"][number]) => boolean) =>
      a()
        .to.users.filter(fn)
        .map((u) => u.username)
        .join(", ");
  return (
    <div class={["alert", nobody(a()) || !a().to.listen ? "bad" : "warn", "admin-change"]}>
      <div class="alert-text">
        <b>{nobody(a()) ? T("Войти в панель будет некому") : T("Вход в панель изменится")}</b>
        <ul>
          <Show when={a().to.listen && a().to.listen !== a().from.listen}>
            <li>
              {T("Новый адрес:")} <code>http://{a().to.listen}/</code>.{" "}
              {T("Прежний перестанет отвечать. Если заходите через ssh -L, пробросьте новый порт.")}
            </li>
          </Show>
          <Show when={!a().to.listen}>
            <li>{T("Адреса панели в конфиге больше нет: после перезапуска она не откроется.")}</li>
          </Show>
          <Show when={a().to.users.length} fallback={<li>{T("Войти можно по токену запуска: его печатает процесс.")}</li>}>
            <Show
              when={names((u) => u.role === "admin")}
              fallback={<li>{T("Ни у кого нет роли admin. Доступ вернёт только перезапуск с исправленным файлом.")}</li>}
            >
              {(who) => (
                <li>
                  {T("Смогут войти по имени и паролю:")} <b>{who()}</b>
                </li>
              )}
            </Show>
            <Show when={!a().from.users.length}>
              <li>{T("Токен запуска перестанет подходить.")}</li>
            </Show>
            <Show when={names((u) => u.role !== "admin")}>
              {(who) => (
                <li>
                  {T("Только метрики, без панели:")} {who()}
                </li>
              )}
            </Show>
            <Show when={names((u) => u.renewed)}>
              {(who) => (
                <li>
                  {T("Новый пароль у:")} {who()}
                </li>
              )}
            </Show>
          </Show>
        </ul>
      </div>
    </div>
  );
}
const takesBack = (v: Checked | null) => !!(v?.undone?.lost.length || v?.undone?.back.length);
/** What the running version got after the draft was started and the draft would take away. */
function Overwritten(props: { undone: Undone }): JSX.Element {
  const rows = () => [
    ...props.undone.lost.map(([n, t]) => ["−", String(n), inked(t.trim())]),
    ...props.undone.back.map((t) => ["+", "", inked(t.trim())]),
  ];
  return (
    <div class="alert warn overwritten">
      <div class="alert-text">
        <b>{T("Активная версия изменилась после начала черновика")}</b>
        <p>{T("Черновик вернёт эти строки к прежнему виду. Чтобы сохранить чужую правку, перенесите её в черновик.")}</p>
        <pre
          innerHTML={
            rows()
              .slice(0, 8)
              .map((r) => r.filter(Boolean).join("  "))
              .join("\n") + (rows().length > 8 ? "\n" + T`…и ещё ${rows().length - 8}` : "")
          }
        />
      </div>
    </div>
  );
}

const people = (list: Array<Person>) => {
  const by = new Map<string, Array<string>>();
  for (const p of list) {
    by.set(p.name, [...(by.get(p.name) || []), p.tag]);
  }
  return [...by].map(([name, tags]) => `${name} (${tags.join(", ")})`).join(", ");
};
function People(props: { people?: PeopleChange }): JSX.Element {
  const p = () => props.people ?? { added: [], removed: [], cut: [] },
    cut = () => p().cut.filter((x) => x.sessions);
  return (
    <Show when={p().added.length || p().removed.length || cut().length}>
      <ul class="people">
        <Show when={p().removed.length}>
          <li class="bad">
            <b>{T("Убраны:")}</b> {people(p().removed)}
          </li>
        </Show>
        <Show when={p().added.length}>
          <li class="ok">
            <b>{T("Добавлены:")}</b> {people(p().added)}
          </li>
        </Show>
        <Show when={cut().length}>
          <li>
            {T("Закроются сеансы:")}{" "}
            {cut()
              .map((x) => `${x.name} (${x.tag}) — ${x.sessions}`)
              .join(", ")}
          </li>
        </Show>
      </ul>
    </Show>
  );
}

function Lines(props: { parts: Array<Part> }): JSX.Element {
  const open = box(new Set<number>());
  let field!: HTMLDivElement;
  createEffect(
    () => props.parts,
    () => open.set(new Set()),
  );
  const row = (r: DiffRow): JSX.Element => (
    <div class={{ add: r[0] === "+", del: r[0] === "-" }}>
      <i>{r[2]}</i>
      <i>{r[3]}</i>
      <span innerHTML={`<b>${r[0] === "-" ? "−" : r[0]}</b> ${r[1]}`} />
    </div>
  );
  return (
    <div class="diff" id="diff" tabindex="0" role="region" aria-label={T("Строки активной версии и черновика")} ref={(el) => (field = el)}>
      <div>
        <For each={props.parts}>
          {(p, i) => (
            <Show when={!open.get().has(i()) && p.fold} fallback={<For each={p.rows ?? p.fold}>{row}</For>}>
              {(fold) => (
                <button
                  type="button"
                  class="fold"
                  onClick={() => {
                    open.set(new Set(open.v).add(i()));
                    field.focus({ preventScroll: true });
                  }}
                >
                  ⋯ {T("Без изменений:")} {counted(fold().length, T("строка"), T("строки"), T("строк"))}
                </button>
              )}
            </Show>
          )}
        </For>
      </div>
    </div>
  );
}

function PreviewResult(): JSX.Element {
  const impact = () => sure(shown.get()?.result).impact;
  return (
    <Show when={shown.get()?.result}>
      {(r) => (
        <div id="preview-result" class={["card pad", { old: !canApply() }]}>
          <Show when={r().admin}>{(a) => <AdminChange change={a()} />}</Show>
          <Show when={takesBack(shown.get())}>
            <Overwritten undone={sure(shown.get()?.undone)} />
          </Show>
          <People people={r().people} />
          <p id="impact">
            {T("Соединения сейчас:")}{" "}
            <b class={impact().closed ? "bad" : ""}>
              {T("закроются:")} {impact().closed}
            </b>{" "}
            · {T("останутся:")} {impact().kept}
            {impact().moved ? (
              <>
                {" "}
                · {T("перенаправить UDP:")} {impact().moved}
              </>
            ) : (
              ""
            )}
            <Show when={impact().closed}>
              <span class="muted">
                {" "}
                (
                {Object.entries(impact().by || {})
                  .filter(([, n]) => n)
                  .map(([k, n]) => `${WHY[k]} — ${n}`)
                  .join("; ")}
                )
              </span>
            </Show>
          </p>
          <Lines parts={shown.get()?.parts ?? []} />
          <details id="components">
            <summary>
              {r().changes.length
                ? T`Компоненты: изменится ${r().changes.length}, останется ${r().kept}`
                : T("Компоненты не требуют пересборки")}
            </summary>
            <ul>
              <For each={r().changes}>
                {(c) => (
                  <li>
                    <b>{c.id}</b> — {CHANGES[c.change] || c.change}
                    {c.causes?.length ? ": " + c.causes.join(", ") : ""}
                  </li>
                )}
              </For>
            </ul>
          </details>
          <Show when={impact().examples.length}>
            <details>
              <summary>{T("Соединения в плане (до 128)")}</summary>
              <ul>
                <For each={impact().examples}>
                  {(c) => (
                    <li>
                      #{c.id} {visible(c.destination)} → {PLAN_ACTIONS[c.action] || c.action}
                      {WHY[c.why] ? ` (${WHY[c.why]})` : ""}
                    </li>
                  )}
                </For>
              </ul>
            </details>
          </Show>
        </div>
      )}
    </Show>
  );
}

const SPLIT = `- match: {auth_user: alice}
  do: {options: {udp: {timeout: 5m}}}
- do: sniff
- match: {auth_user: alice}
  to: block`;
// What the last check said, in the bar: it is on screen wherever the page is scrolled to.
function CheckNote(): JSX.Element {
  const v = () => shown.get(),
    old = () => !!v()?.result && !v()?.pending && !canApply();
  return (
    <div id="check-note" class="check-note" role="status">
      <Show when={!v() && tooBig()}>
        <p class="muted">{bigText()}</p>
      </Show>
      <Show when={v()?.pending}>
        <p class="muted">
          <span class="spin" aria-hidden="true" />
          {T("Проверяется…")}
        </p>
      </Show>
      <Show when={v()?.error}>
        {(e) => (
          <div class="bad">
            <ErrorText error={e()} />
            <Show when={/right before `to: block`/.test(e().raw ?? "")}>
              <details open={innerWidth > 860} class="example">
                <summary>{T("Пример: правила разделены")}</summary>
                <pre innerHTML={inked(SPLIT)} />
              </details>
            </Show>
            <ErrorExtras error={e()} />
            <Show when={outdated()}>
              <p class="muted">{T("Черновик изменён после проверки") + ": " + T("нажмите «Показать изменения»")}</p>
            </Show>
          </div>
        )}
      </Show>
      <Show when={v()?.result && !sure(v()).pending}>
        <Show
          when={!old()}
          fallback={
            <p class="muted">
              {(sure(v()).text === draft.get() ? T("Активная версия изменилась") : T("Черновик изменён после проверки")) +
                (tooBig()
                  ? ": " + T("нажмите «Показать изменения»")
                  : sure(v()).text === draft.get()
                    ? ": " + T("черновик проверится заново")
                    : "")}
            </p>
          }
        >
          <p>
            <Show when={sure(v()?.result).admin}>
              {(a) => (
                <b class={nobody(a()) ? "bad" : "warn"}>
                  {nobody(a()) ? T("Войти в панель будет некому") : T("Вход в панель изменится")} ·{" "}
                </b>
              )}
            </Show>
            <Show when={takesBack(v())}>
              <b class="warn">{T("Черновик отменит чужую правку")} · </b>
            </Show>
            <span class="ok">{T("Проверено")}</span> · {T("строки:")} +{sure(v()?.count)[0]} −{sure(v()?.count)[1]} · {T("закроются:")}{" "}
            <b class={sure(v()?.result).impact.closed ? "bad" : ""}>{sure(v()?.result).impact.closed}</b> ·{" "}
            <button type="button" id="show-details" class="link" onClick={showDetails}>
              {T("Подробнее")}
            </button>
          </p>
        </Show>
      </Show>
    </div>
  );
}

const now = box(0),
  onTrial = () => !!snap.get()?.confirm;
const keepVersion = async () => {
  const { confirmed } = await api<{ confirmed: boolean }>("confirm", {});
  if (confirmed) {
    trial = null;
  }
  toast(confirmed ? T("Версия оставлена") : T("Время вышло: прежняя версия уже вернулась"), confirmed ? { action: saveAction() } : true);
};
const takeBack = async () => {
  await api("rollback", {});
};
/** The version on trial, with what keeps it and what takes it back. */
export function Trial(props: { class?: string }): JSX.Element {
  const left = () => {
    now.get();
    return Math.max(0, Math.ceil((Number(snap.get()?.confirm?.until_ms) - serverNow()) / 1000));
  };
  return (
    <div class={["dock-row trial", props.class]} role="group" aria-label={T("Версия на пробу")}>
      <span class="dot warn" />
      <b>{left() ? T`Применено на пробу: прежняя версия вернётся через ${left()} с` : T("Возвращается прежняя версия…")}</b>
      <span class="sp" />
      <Act id="keep" class="primary" focus="#save" busy={T("Сохраняется…")} run={keepVersion}>
        {T("Оставить")}
      </Act>
      <Act id="take-back" focus="#preview" busy={T("Возвращается…")} run={takeBack}>
        {T("Вернуть")}
      </Act>
    </div>
  );
}

const nowhere = () => snap.get()?.can_save === false;
function DraftBar(): JSX.Element {
  const [guarded, setGuarded] = createSignal(false);
  const applyDraft = async (e: { currentTarget: HTMLElement }) => {
    const el = e.currentTarget,
      v = shown.v,
      admin = v?.result?.admin,
      back = takesBack(v),
      onTry = guarded();
    if (
      (admin || back) &&
      !(await ask({
        title: admin ? T("Изменить вход в панель?") : T("Отменить чужую правку?"),
        ok: T("Применить"),
        danger: back || (!!admin && (nobody(admin) || !admin.to.listen)),
        text: () => (
          <>
            {admin ? <AdminChange change={admin} /> : ""}
            {back && v?.undone ? <Overwritten undone={v.undone} /> : ""}
            {back && v?.result?.people?.removed.length ? <People people={{ ...v.result.people, added: [], cut: [] }} /> : ""}
          </>
        ),
      }))
    ) {
      return;
    }
    await run(
      el,
      async () => {
        const r = await apply(onTry ? { confirm: TRIAL } : {});
        setGuarded(false);
        if (draft.v === snap.v?.source) {
          previewView.set(null);
        }
        toast(
          onTry
            ? T`Применено на пробу · ${r.closed} закрыто · ${r.kept} сохранено`
            : T`Применено · ${r.closed} закрыто · ${r.kept} сохранено`,
          { action: onTry || elsewhere.v ? undefined : saveAction() },
        );
      },
      { focus: onTry ? "#keep" : "#save" },
    );
    // What says where the panel went stands at the top of the page.
    if (elsewhere.v) {
      document.querySelector<HTMLElement>("#elsewhere button")?.focus();
    }
  };
  return (
    <Show when={!demo() && (dirty() || unsaved() || nowhere() || onTrial())}>
      <div class="drafted dock" id="draft-bar">
        <Show when={dirty()}>
          <CheckNote />
          <div class="dock-row">
            <span class="dot warn" />
            <b>{T("Черновик отличается от активной версии")}</b>
            <span class="sp" />
            <label class="chk">
              <input
                type="checkbox"
                id="on-trial"
                checked={guarded()}
                disabled={onTrial()}
                onChange={(e) => setGuarded(e.currentTarget.checked)}
              />
              {T("Вернуть, если не подтвержу за 60 с")}
            </label>
            <Act
              id="preview"
              title="Ctrl+Enter, Ctrl+S"
              busy={T("Проверяется…")}
              run={() => {
                asked = true;
                return check();
              }}
            >
              {T("Показать изменения")}
            </Act>
            <Act
              id="apply"
              class="primary"
              busy={T("Применяется…")}
              disabled={!canApply() || onTrial()}
              title={
                onTrial()
                  ? T("Сначала оставьте или верните версию, применённую на пробу")
                  : canApply()
                    ? ""
                    : T("Сначала проверьте текущую версию черновика")
              }
              onClick={applyDraft}
            >
              {T("Применить")}
            </Act>
          </div>
        </Show>
        <Show when={onTrial() && view.get() === "config"}>
          <Trial />
        </Show>
        <Show when={unsaved()}>
          <div class="dock-row">
            <span class={["dot", dirty() ? "muted" : "warn"]} />
            <b>{T("Активная версия отличается от файла")}</b>
            <span class="sp" />
            <Act
              id="save"
              disabled={onTrial()}
              title={
                onTrial()
                  ? T("Сначала оставьте или верните версию, применённую на пробу")
                  : T("Прежний файл останется рядом: config.yaml.bak")
              }
              onClick={saveToFile}
              busy={T("Сохраняется…")}
            >
              {dirty() ? T("Сохранить активную версию в файл") : T("Сохранить в файл")}
            </Act>
          </div>
        </Show>
        <Show when={nowhere()}>
          <div class="dock-row" id="nowhere">
            <span class="dot muted" />
            <b>{T("Действует до перезапуска: сохранить некуда")}</b>
            <span class="muted small">{T("Конфиг запущен с -C или из stdin: скачайте активную версию.")}</span>
            <button
              type="button"
              id="download-active"
              title={T("Скачать активную версию")}
              onClick={() => download(sure(snap.v).source, "config.yaml")}
            >
              {T("Скачать")}
            </button>
          </div>
        </Show>
      </div>
    </Show>
  );
}

// The file on disk that the process could not take, with the line it stumbled on.
function BrokenFile(): JSX.Element {
  const [file, setFile] = createSignal<string | null>(null);
  const wrong = () => snap.get()?.file_error;
  const look = async () => {
    const r = await api<{ file: string }>("disk");
    setFile(r.file);
  };
  const lines = () => {
    const text = file() ?? "",
      raw = text.split("\n"),
      n = wrong()?.line;
    return ink(text)
      .map((l, i) => {
        const at = String(i + 1).padStart(4) + "  ";
        return i + 1 === n ? `<mark>${at}${esc(raw[i])}</mark>` : at + l;
      })
      .join("\n");
  };
  return (
    <>
      <Show when={wrong()}>
        <div id="file-error" class="alert bad" role="alert">
          <div class="alert-text">
            <b>{T("Файл на диске с ошибкой, работает прежняя версия")}</b>
            <p>
              {sure(wrong()).line ? T("строка") + " " + sure(wrong()).line + ": " : ""}
              {sure(wrong()).message}
            </p>
            <div class="actions">
              <Act id="show-file" own run={look} busy={T("Открывается…")}>
                {T("Показать файл")}
              </Act>
            </div>
          </div>
        </div>
      </Show>
      <Show when={file() !== null}>
        <Modal title={T("Файл на диске")} class="file-box" onClose={() => setFile(null)} returnTo="#show-file">
          <pre
            class="file"
            tabindex="0"
            aria-label={T("Файл на диске")}
            ref={(el) => requestAnimationFrame(() => el.querySelector("mark")?.scrollIntoView({ block: "center" }))}
            innerHTML={lines()}
          />
        </Modal>
      </Show>
    </>
  );
}

async function rollback(e: { currentTarget: HTMLElement }) {
  const el = e.currentTarget;
  if (
    !(await ask({
      title: T("Вернуть предыдущую версию?"),
      text:
        T("Процесс вернётся к предыдущей версии. Некоторые соединения могут закрыться.") +
        (dirty() ? T(" Неприменённый черновик сохранится.") : ""),
      ok: T("Вернуть"),
    }))
  ) {
    return;
  }
  await run(el, async () => {
    returned = (await api<Applied>("rollback", {})).revision;
    toast(T("Предыдущая версия восстановлена в процессе"));
  });
}

// Ctrl+S and Ctrl+Enter check the draft from anywhere in the section; by the key's place, so in any layout.
function checkKeys(e: KeyboardEvent) {
  const save = e.code === "KeyS",
    enter = e.key === "Enter";
  if (
    view.v !== "config" ||
    !snap.v ||
    e.altKey ||
    !(e.ctrlKey || e.metaKey) ||
    (!save && !enter) ||
    closest(e, ".modal") ||
    (enter && closest(e, "#object-form"))
  ) {
    return;
  }
  e.preventDefault();
  e.stopPropagation();
  if (draft.v === snap.v.source) {
    toast(T("Проверять нечего: черновик совпадает с активной версией"));
  } else {
    document.getElementById("preview")?.click();
  }
}
const CHECK = "ours check -c /etc/ours/config.yaml --view";

export function Config(): JSX.Element {
  createEffect(
    () => snap.get(),
    (s) => {
      if (s) {
        keepBase(s);
        followTrial(s);
      }
    },
  );
  createEffect(() => previewView.get(), showResult);
  let last = "";
  createEffect(
    () => [draft.get(), snap.get()?.revision] as const,
    ([text, revision]) => {
      const key = revision + text;
      if (key !== last) {
        last = key;
        checkSoon();
      }
    },
  );
  createEffect(onTrial, (on) => {
    if (!on) {
      return;
    }
    const id = setInterval(() => {
      now.set(now.v + 1);
      if (paused.v && Number(snap.v?.confirm?.until_ms) < serverNow() - 2500) {
        void refresh();
      }
    }, 1000);
    return () => clearInterval(id);
  });
  // The message above the bar follows a scroll: it is told that way that the bar grew or what is over it moved it.
  onSettled(() => {
    const seen = new ResizeObserver(() => dispatchEvent(new Event("scroll")));
    seen.observe(sure(document.querySelector("#config .body")));
    return () => seen.disconnect();
  });
  onSettled(() => {
    document.addEventListener("keydown", checkKeys, true);
    return () => document.removeEventListener("keydown", checkKeys, true);
  });
  const showGraph = () => {
    sourceMode.set(false);
    tab("config");
  };
  const top = (
    <>
      <div class="seg" role="group" aria-label={T("Вид")}>
        <button type="button" id="show-graph" class={{ on: !sourceMode.get() }} aria-pressed={flag(!sourceMode.get())} onClick={showGraph}>
          {T("Граф")}
        </button>
        <button
          type="button"
          id="show-source"
          class={{ on: sourceMode.get() }}
          aria-pressed={flag(sourceMode.get())}
          onClick={() => openConfig(true)}
        >
          YAML
        </button>
      </div>
      <Show when={dirty()}>
        <span id="dirty" class="status warn">
          {T("Черновик")}
        </span>
      </Show>
      <button
        type="button"
        id="undo-draft"
        class="ghost"
        disabled={!undoLog.get().length || demo() || locked()}
        onClick={() => void undoDraft()}
      >
        ↶ {T("Отменить правку")}
      </button>
      <button type="button" id="reset-draft" class="ghost" disabled={!dirty() || demo() || locked()} onClick={() => void resetDraft()}>
        {T("Сбросить черновик")}
      </button>
      <span class="sp" />
      <AddMenu />
      <button
        type="button"
        id="download"
        class="ghost"
        title={dirty() ? T("Скачать черновик") : T("Скачать активную версию")}
        onClick={() => download(draft.v, "config.yaml")}
      >
        {T("Скачать")}
      </button>
      <Hint label={T("Как показать конфиг другим")}>
        {T(
          "В файле лежат ключи и пароли. Чтобы попросить о помощи, покажите вывод этой команды: секреты в нём скрыты, имена серверов остаются.",
        )}
        <span class="command">
          <code>
            {CHECK.replace(/ --view$/, " ")}
            <span class="nobr">--view</span>
          </code>
          <Copy text={CHECK} />
        </span>
      </Hint>
      <Act id="rollback" class="ghost" busy={T("Возвращается…")} disabled={demo() || !snap.get()?.can_rollback} onClick={rollback}>
        {T("Вернуть предыдущую")}
      </Act>
    </>
  );
  return (
    <Page name="config" class="wide" top={top}>
      <BrokenFile />
      <GraphView />
      <SourceView />
      <PreviewResult />
      <DraftBar />
    </Page>
  );
}
