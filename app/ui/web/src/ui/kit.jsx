import { For, Show, createEffect, createSignal, onSettled } from "solid-js";
import { Portal } from "@solidjs/web";
import { T } from "../i18n.js";
import { api, action, draft, notice, offline, run, setDraft, snap, toast } from "../store.js";
import { isActing, keepFocus, locked } from "./act.js";
import { question } from "./ask.js";

export { locked };

/** A button that changes state. `run` is the action, `busy` its words while it goes («Проверяется…»).
 *  Others wait for it unless `own`. In a form use type="submit" and start with `run(e.submitter, …)`. */
export function Act(props) {
  let el;
  const on = () => isActing(el);
  return (
    <button
      ref={(e) => {
        el = e;
        props.ref?.(e);
      }}
      type={props.type || "button"}
      id={props.id}
      class={props.class}
      title={props.title}
      {...props.attrs}
      aria-label={on() ? undefined : props.label}
      aria-busy={on() ? "true" : undefined}
      aria-disabled={on() ? "true" : undefined}
      disabled={!on() && !!(props.disabled || (!props.own && locked()) || (!props.offline && offline()))}
      onClick={(e) => {
        if (on()) {
          e.preventDefault();
          return;
        }
        if (props.run) run(el, props.run, { own: props.own, focus: props.focus });
        else props.onClick?.(e);
      }}
    >
      <Show when={on()} fallback={props.children}>
        <span class="spin" aria-hidden="true" />
        {props.busy || props.children}
      </Show>
    </button>
  );
}

/** «?» with a text that opens beside it by touch, mouse or keyboard; Esc closes. */
export function Hint(props) {
  const [open, setOpen] = createSignal(false);
  let wrap;
  createEffect(open, (on) => {
    if (!on) return;
    const away = (e) => {
      if (!wrap.contains(e.target)) setOpen(false);
    };
    // Before the window it may stand in: the first Esc is for the text.
    const esc = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        setOpen(false);
        wrap.querySelector("button").focus();
      }
    };
    document.addEventListener("pointerdown", away);
    document.addEventListener("keydown", esc, true);
    const tip = wrap.querySelector(".tip"),
      r = tip.getBoundingClientRect(),
      edge = document.documentElement.clientWidth - 8;
    if (r.right > edge) tip.style.marginLeft = edge - r.right + "px";
    return () => {
      document.removeEventListener("pointerdown", away);
      document.removeEventListener("keydown", esc, true);
    };
  });
  return (
    <span
      class="hintbox"
      ref={(el) => (wrap = el)}
      onFocusOut={(e) => {
        if (e.relatedTarget && !wrap.contains(e.relatedTarget)) setOpen(false);
      }}
    >
      <button
        type="button"
        class="hint"
        aria-expanded={String(open())}
        aria-label={props.label || T("Пояснение")}
        onClick={() => setOpen(!open())}
      >
        ?
      </button>
      <Show when={open()}>
        <span class="tip" role="note">
          {props.text || props.children}
        </span>
      </Show>
    </span>
  );
}

let opened = 0;
export const modalOpen = () => opened > 0;

/** A window over the page: the focus stays in it, Esc and ✕ call `onClose`, then the focus goes back.
 *  `side` makes it a sheet from the right (from below on a phone); `guard` is asked before closing. */
export function Modal(props) {
  let box;
  const back = keepFocus(document.activeElement, props.returnTo);
  const shut = async () => {
    if (props.guard && !(await props.guard())) return;
    props.onClose();
  };
  onSettled(() => {
    opened++;
    (
      box.querySelector("[autofocus]") ||
      box.querySelector(".modal-body :is(input,textarea,select,button):not(:disabled)") ||
      box.querySelector("button")
    )?.focus();
    return () => {
      opened--;
      requestAnimationFrame(back);
    };
  });
  const keys = (e) => {
    if (e.key === "Escape") {
      if (!e.defaultPrevented) {
        e.preventDefault();
        shut();
      }
      e.stopPropagation();
      return;
    }
    if (e.key !== "Tab") return;
    const all = [...box.querySelectorAll('button,input,select,textarea,a[href],summary,[tabindex="0"]')].filter(
      (x) => !x.disabled && x.checkVisibility(),
    );
    const last = e.shiftKey ? all[0] : all.at(-1);
    if (document.activeElement === last || !box.contains(document.activeElement)) {
      e.preventDefault();
      (e.shiftKey ? all.at(-1) : all[0])?.focus();
    }
  };
  return (
    <Portal mount={document.body}>
      <div class={["modal", { side: props.side }]} onKeyDown={keys}>
        <div class="modal-back" onClick={() => shut()} />
        <div
          class={["card modal-box", props.class]}
          id={props.id}
          role={props.alert ? "alertdialog" : "dialog"}
          aria-modal="true"
          aria-label={props.title}
          ref={(el) => (box = el)}
        >
          <header>
            <h3>{props.title}</h3>
            {props.head}
            <span class="sp" />
            <button type="button" class="x" aria-label={T("Закрыть")} onClick={() => shut()}>
              ✕
            </button>
          </header>
          <div class="modal-body pad">{props.children}</div>
          <Show when={props.foot}>
            <div class="modal-foot">{props.foot}</div>
          </Show>
        </div>
      </div>
    </Portal>
  );
}
export function Question() {
  return (
    <Show when={question.get()} keyed>
      {(q) => (
        <Modal
          alert
          id="ask"
          class="ask"
          title={q.title}
          onClose={() => q.answer(false)}
          foot={
            <>
              <button type="button" id="ask-no" onClick={() => q.answer(false)}>
                {q.cancel || T("Отмена")}
              </button>
              <button type="button" id="ask-yes" class={q.danger ? "primary bad" : "primary"} onClick={() => q.answer(true)}>
                {q.ok || T("Да")}
              </button>
            </>
          }
        >
          {typeof q.text === "string" ? <p>{q.text}</p> : q.text}
        </Modal>
      )}
    </Show>
  );
}

/** An empty place: why it is there and a button that opens the YAML with an example of `path` as a draft;
 *  `needs` — other sections the example cannot do without, put in when the draft has none. */
export function Empty(props) {
  const example = async () => {
    const missing = Object.entries(props.needs || {}).filter(([name]) => !new RegExp(`^${name}:`, "m").test(draft.v));
    setDraft(
      (
        await api("draft", {
          source: draft.v,
          steps: [...missing, [props.path, props.example]].map(([path, value]) => ({ op: "set", path, value })),
        })
      ).source,
    );
    toast(T("Пример вставлен в черновик: поправьте его и нажмите «Показать изменения»"));
    await openYaml(props.path);
  };
  return (
    <div class="empty">
      <p>{props.why}</p>
      <div class="actions">
        <Show when={props.example}>
          <Act run={example} busy={T("Открывается…")}>
            {props.label || T("Вставить пример в YAML")}
          </Act>
        </Show>
        {props.children}
      </div>
    </div>
  );
}
let openYaml = () => {};
/** The config section gives its `openYamlAt` here, so the shared blocks need not import a section. */
export const setYamlOpener = (fn) => {
  openYaml = fn;
};

/** Copies text; where the clipboard is closed, shows it selected in a field. */
export async function copyText(text, done = T("Скопировано")) {
  try {
    await navigator.clipboard.writeText(text);
    toast(done);
  } catch {
    shown.set(text);
  }
}
export const Copy = (props) => (
  <button
    type="button"
    class="small"
    aria-label={props.label}
    onClick={(e) => {
      e.preventDefault();
      copyText(props.text);
      props.onCopied?.();
    }}
  >
    {props.children || T("Копировать")}
  </button>
);
const shown = (() => {
  const [get, set] = createSignal(null);
  return { get, set: (v) => set(() => v) };
})();
export function CopyByHand() {
  return (
    <Show when={shown.get()}>
      {(text) => (
        <Modal title={T("Скопируйте текст")} onClose={() => shown.set(null)}>
          <p class="muted">{T("Браузер не дал доступ к буферу обмена: выделенный текст можно скопировать клавишами.")}</p>
          <textarea rows="6" readonly value={text()} ref={(el) => requestAnimationFrame(() => el.select())} />
        </Modal>
      )}
    </Show>
  );
}

/** «N новых»: rows that came while the pointer or the focus was in the table wait behind this button. */
export const Fresh = (props) => (
  <Show when={props.count}>
    <button type="button" class="fresh" onClick={props.onClick}>
      {T`Новых: ${props.count}`} ↑
    </button>
  </Show>
);

// What an error says beside its text: the server's own words and the buttons that help.
export function ErrorExtras(props) {
  return (
    <>
      <Show when={props.error?.raw}>
        <details class="raw">
          <summary>{T("Ответ сервера")}</summary>
          <code>{props.error.raw}</code>
        </details>
      </Show>
      <Show when={props.error?.actions?.length}>
        <div class="actions">
          <For each={props.error.actions}>{(a) => <Act onClick={a.run}>{a.label}</Act>}</For>
        </div>
      </Show>
    </>
  );
}
export const dismissNotice = () => notice.set(null);
export { action, run, snap };
