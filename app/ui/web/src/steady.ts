import { createEffect, createMemo, createSignal, onSettled } from "solid-js";
import { holds } from "./util.ts";

// A finger leaves nothing over the list, though the page still counts what it touched as hovered.
let pointer = "";
addEventListener(
  "pointerover",
  (e) => {
    pointer = e.pointerType;
  },
  true,
);
type Boxes = () => Array<HTMLElement | null | undefined>;
type Steady<R> = { list: () => Array<R>; fresh: () => number; take: () => void };
/** A list that stands still while the pointer or the focus is in it: its rows are updated in place and
 *  new ones are counted by `fresh()` until `take()`. `rows()` — the list as it would be now; `find()` —
 *  a Map with the present state of rows that left it; `by()` — what the user asked for: when it changes,
 *  the list is taken anew. `boxes()` — the elements to watch. */
export function steady<R extends { id: string | number }>({
  rows,
  by,
  boxes,
  find,
}: {
  rows: () => Array<R>;
  by: () => string;
  boxes: Boxes;
  find?: () => Map<R["id"], R>;
}): Steady<R> {
  const [turn, setTurn] = createSignal(0),
    [left, setLeft] = createSignal(0);
  const inside = () =>
    boxes().some((b) => b?.checkVisibility() && (b.contains(document.activeElement) || (pointer === "mouse" && b.matches(":hover"))));
  const state = createMemo<{ key: string; list: Array<R>; known: Set<R["id"]>; fresh: number }>((prev) => {
    const all = rows(),
      key = by() + " " + turn();
    left();
    if (!prev?.list.length || prev.key !== key || !inside()) {
      return { key, list: all, known: new Set(all.map((x) => x.id)), fresh: 0 };
    }
    const now = find?.();
    return {
      ...prev,
      list: now ? prev.list.map((x) => now.get(x.id) || x) : prev.list,
      fresh: all.filter((x) => !prev.known.has(x.id)).length,
    };
  });
  // Whether the focus really left is known only after the event.
  const leave = (e: FocusEvent | PointerEvent) => {
    if (!boxes().some((b) => b && holds(b, e.relatedTarget))) {
      setTimeout(() => setLeft((n) => n + 1));
    }
  };
  onSettled(() => {
    const still = boxes().filter((b) => !!b);
    for (const b of still) {
      b.addEventListener("pointerleave", leave);
    }
    document.addEventListener("focusout", leave);
    return () => {
      for (const b of still) {
        b.removeEventListener("pointerleave", leave);
      }
      document.removeEventListener("focusout", leave);
    };
  });
  return { list: () => state().list, fresh: () => state().fresh, take: () => setTurn((n) => n + 1) };
}

/** Shows the beginning of a list after what it shows was changed. */
export function toStart(box: HTMLElement | null | undefined): void {
  if (!box?.checkVisibility()) {
    return;
  }
  box.scrollTop = 0;
  const top = box.getBoundingClientRect().top;
  if (top < 40) {
    box.scrollIntoView({ block: "start" });
  }
}
/** Runs `toStart` when `by()` changes. */
export function startOn(by: () => string, box: () => HTMLElement | undefined): void {
  let was: string | undefined;
  createEffect(by, (now) => {
    if (was !== undefined && was !== now) {
      toStart(box());
    }
    was = now;
  });
}
