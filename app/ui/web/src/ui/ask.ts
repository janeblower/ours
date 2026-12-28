import { box } from "../store.ts";
import type { JSX } from "@solidjs/web";

type Asked = {
  title: string;
  text?: JSX.Element | (() => JSX.Element);
  ok?: string;
  cancel?: string;
  danger?: boolean;
};
// The page's own question in place of the browser's confirm(): one at a time.
export const question = box<(Asked & { answer: (yes: boolean) => void }) | null>(null);
/** Asks and resolves to whether the answer was yes: `if (await ask({ title, text, ok, danger })) …`. */
export function ask({ title, text = "", ok, cancel, danger = false }: Asked): Promise<boolean> {
  question.v?.answer(false);
  return new Promise((done) => {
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
    });
  });
}
