import { box } from "../store.js";

// The page's own question in place of the browser's confirm(): one at a time.
export const question = box(null);
/** Asks and resolves to whether the answer was yes: `if (await ask({ title, text, ok, danger })) …`. */
export function ask({ title, text = "", ok, cancel, danger = false }) {
  question.v?.answer(false);
  return new Promise((done) =>
    question.set({
      title,
      text,
      ok,
      cancel,
      danger,
      answer: (yes) => {
        question.set(null);
        done(yes);
      },
    }),
  );
}
