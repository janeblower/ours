import { createEffect, onSettled } from "solid-js";
import { ink } from "../yaml-ink.ts";
import type { JSX } from "@solidjs/web";

/** Colours the YAML of the field right before it, whose own letters are clear: only the lines in view are drawn over it. */
export function YamlInk(props: { text: string }): JSX.Element {
  let over!: HTMLDivElement,
    pre!: HTMLPreElement,
    rows: Array<string> = [];
  const fieldOf = () => {
    const field = over.previousElementSibling;
    if (!(field instanceof HTMLElement)) {
      throw new TypeError("YamlInk stands right after its field");
    }
    return field;
  };
  const paint = () => {
    const field = fieldOf(),
      style = getComputedStyle(field),
      line = Number.parseFloat(style.lineHeight),
      top = Number.parseFloat(style.paddingTop) - field.scrollTop;
    const first = Math.max(0, Math.floor(-top / line));
    for (const [side, at] of Object.entries({
      left: field.offsetLeft + field.clientLeft,
      top: field.offsetTop + field.clientTop,
      width: field.clientWidth,
      height: field.clientHeight,
    })) {
      over.style.setProperty(side, at + "px");
    }
    pre.style.left = Number.parseFloat(style.paddingLeft) - field.scrollLeft + "px";
    pre.style.top = top + first * line + "px";
    pre.innerHTML = rows.slice(first, first + Math.ceil(field.clientHeight / line) + 1).join("\n");
  };
  createEffect(
    () => props.text,
    (text) => {
      rows = ink(text.replaceAll(/\r\n?/g, "\n"));
      paint();
    },
  );
  onSettled(() => {
    const field = fieldOf(),
      sized = new ResizeObserver(paint);
    sized.observe(field);
    field.addEventListener("scroll", paint);
    return () => {
      sized.disconnect();
      field.removeEventListener("scroll", paint);
    };
  });
  return (
    <div class="ink" inert ref={(el) => (over = el)}>
      <pre ref={(el) => (pre = el)} />
    </div>
  );
}
