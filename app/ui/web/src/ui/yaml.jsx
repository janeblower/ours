import { createEffect, onSettled } from "solid-js";
import { ink } from "../yaml-ink.js";

/** Colours the YAML of the field right before it, whose own letters are clear: only the lines in view are drawn over it. */
export function YamlInk(props) {
  let over,
    rows = [];
  const paint = () => {
    const field = over.previousElementSibling,
      style = getComputedStyle(field),
      line = parseFloat(style.lineHeight),
      top = parseFloat(style.paddingTop) - field.scrollTop;
    const first = Math.max(0, Math.floor(-top / line)),
      pre = over.firstChild;
    for (const [side, at] of Object.entries({
      left: field.offsetLeft + field.clientLeft,
      top: field.offsetTop + field.clientTop,
      width: field.clientWidth,
      height: field.clientHeight,
    }))
      over.style[side] = at + "px";
    pre.style.left = parseFloat(style.paddingLeft) - field.scrollLeft + "px";
    pre.style.top = top + first * line + "px";
    pre.innerHTML = rows.slice(first, first + Math.ceil(field.clientHeight / line) + 1).join("\n");
  };
  createEffect(
    () => props.text,
    (text) => {
      rows = ink(text.replace(/\r\n?/g, "\n"));
      paint();
    },
  );
  onSettled(() => {
    const field = over.previousElementSibling,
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
      <pre />
    </div>
  );
}
