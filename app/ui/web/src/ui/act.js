import { flush } from "solid-js";
import { box, busy, failure, notice, refresh, toastBox } from "../store.js";

// The buttons whose action is running: each shows a spinner and its own words.
const acting = box(new Set());
export const isActing = (el) => acting.get().has(el);
/** Whether a control that changes state has to wait for the running action. */
export const locked = () => busy.get();

let pressed = null;
addEventListener(
  "click",
  (e) => {
    pressed = e.target.closest?.("button") || null;
    setTimeout(() => {
      pressed = null;
    });
  },
  true,
);

const usable = (el) => el?.isConnected && !el.disabled && el.getAttribute("aria-disabled") !== "true" && el.checkVisibility();
const FOCUSABLE = 'button:not(:disabled),input:not(:disabled),select:not(:disabled),textarea,a[href],[tabindex="0"]';
const within = (el) => el && usable(el) && (el.matches(FOCUSABLE) ? el : [...el.querySelectorAll(FOCUSABLE)].find(usable));
/** Remembers where the focus is; the returned function puts it back when the page dropped it:
 *  on `to` (a selector), the control, what took its place, its row, a row beside it or the title of the section. */
export function keepFocus(from = document.activeElement, to) {
  const ROW = "tr,[data-row],.event",
    row = from?.closest?.(ROW),
    id = from?.id,
    near = [row, row?.nextElementSibling, row?.previousElementSibling],
    section = from?.closest?.(".view");
  // A list drawn anew has other rows: the one that stands in the same place is taken.
  const list = row?.parentElement.closest("[id],[data-endpoint]"),
    listed = list && (list.dataset.endpoint ? `[data-endpoint="${CSS.escape(list.dataset.endpoint)}"]` : "#" + CSS.escape(list.id)),
    index = list ? [...list.querySelectorAll(ROW)].indexOf(row) : -1;
  const sameplace = () => {
    const rows = listed ? [...document.querySelectorAll(`${listed} :is(${ROW})`)] : [];
    return rows[Math.min(index, rows.length - 1)];
  };
  return () => {
    // A window closed by starting an action: the action takes care of the focus when it is over.
    if (busy.v) return;
    flush();
    const now = document.activeElement;
    if (now && now !== document.body && usable(now)) return;
    const title =
      section?.isConnected && section.checkVisibility() ? section.querySelector("h2") : document.querySelector(".view:not([hidden]) h2");
    const next =
      (to && within(document.querySelector(to))) ||
      (usable(from) && from !== document.body && from) ||
      (id && usable(document.getElementById(id)) && document.getElementById(id)) ||
      near.map(within).find(Boolean) ||
      within(sameplace()) ||
      title;
    next?.focus({ preventScroll: next === title });
  };
}

/** Runs a change on the server for the button `el`: it shows that it works, the others wait, failures
 *  are shown, the page is read again and the focus never falls to `body`.
 *  own: true — takes its time beside the others and holds nobody; focus — a selector to go to after. */
export async function run(el, fn, { own = false, focus } = {}) {
  if ((!own && busy.v) || acting.v.has(el)) return;
  const back = keepFocus(el instanceof Element ? el : undefined, focus);
  if (el) acting.set(new Set(acting.v).add(el));
  if (!own) busy.set(true);
  notice.set(null);
  toastBox.set(null);
  try {
    return await fn();
  } catch (e) {
    failure(e);
  } finally {
    if (el) {
      const rest = new Set(acting.v);
      rest.delete(el);
      acting.set(rest);
    }
    if (!own) busy.set(false);
    await refresh(true);
    back();
  }
}
/** `run` for the button just pressed, or for none when a list or a key started it. */
export const action = (fn, options) => run(pressed, fn, options);
