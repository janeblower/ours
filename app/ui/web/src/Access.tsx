import { For, Show, createEffect, createSignal, onSettled } from "solid-js";
import { T } from "./i18n.ts";
import { ask, box, explain, offline, question, saveAction, toast, unsaved as unwritten } from "./store.ts";
import { prefs } from "./persist.ts";
import { download, visible, problemOf, sleep, sure } from "./util.ts";
import { Act, Hint, Modal, copyText } from "./ui/kit.tsx";
import type { JSX } from "@solidjs/web";
import type { ClientAnswer, ClientLink, Done } from "./types.ts";

const FORMATS: Record<string, string> = {
  wg: "WireGuard (.conf)",
  awg: "AmneziaWG (.conf)",
  "sing-box": "sing-box (endpoint)",
  xray: "Xray (outbound)",
};
const HOST = "ours-server-host",
  NAME = /^[\p{L}\d]([\p{L}\d-]|\.(?!\.))*$/u;
const ASCII = /^[^\u0080-\u{10ffff}]*$/u;
const parsed = (host: string) => {
  try {
    return new URL(`http://${host}`).hostname;
  } catch {
    return "";
  }
};
export const isIpv6 = (text: string): boolean => /^[\da-f:.]+$/i.test(text) && text.includes(":") && !!parsed(`[${text}]`);
// A name in other letters goes into links as they are read everywhere, in xn--; '' when it is no address.
const reach = (text: string): string => {
  if (isIpv6(text)) {
    return text;
  }
  const host = NAME.test(text) ? parsed(text) : "";
  return host && ASCII.test(text) ? text : host;
};
/** The address clients reach this server at, as it was typed in this browser; undefined leaves it to the server. */
const serverHost = () => reach(prefs.get(HOST) || "") || undefined;
/** Makes a request that needs the address clients reach the server at. A server without one of its own
 *  gives nothing to open a window with, so the address is asked for first. */
export async function atHost<R>(request: (host: string | undefined) => Promise<R>): Promise<R> {
  let field: HTMLInputElement | undefined;
  for (let given = ""; ;) {
    try {
      return await request(serverHost());
    } catch (error_) {
      const error = problemOf(error_);
      if (!/the host has no WAN address/.test(error.raw || error.message)) {
        throw error;
      }
      if (
        !(await ask({
          title: T("Адрес сервера"),
          text: () => (
            <Unknown
              given={given}
              ref={(el) => {
                field = el;
              }}
            />
          ),
          ok: T("Продолжить"),
        }))
      ) {
        throw Object.assign(error, { shown: true });
      }
      given = sure(field).value.trim();
      if (reach(given)) {
        prefs.set(HOST, given);
      }
    }
  }
}
const Unknown = (props: { given: string; ref: (el: HTMLInputElement) => void }): JSX.Element => (
  <>
    <p id="host-why">
      {T(
        "Сервер не знает своего внешнего адреса. Впишите домен или IP, по которому клиенты найдут его снаружи: он запомнится в этом браузере.",
      )}
    </p>
    <input
      id="host-given"
      ref={props.ref}
      value={props.given}
      autocomplete="off"
      autocapitalize="none"
      spellcheck={false}
      inputmode="url"
      aria-label={T("Адрес сервера")}
      aria-invalid={props.given ? "true" : undefined}
      aria-describedby="host-why host-wrong"
      onKeyDown={(e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          question.v?.answer(true);
        }
      }}
    />
    <Show when={props.given}>
      <p id="host-wrong" class="bad small" role="alert">
        {T("Нужен только домен или IP, без https:// и порта.")}
      </p>
    </Show>
  </>
);

export type AccessWindow = {
  title: string;
  result: ClientAnswer;
  note?: string;
  once?: boolean;
  person?: boolean;
  returnTo?: string;
  again: (host: string | undefined) => Promise<ClientAnswer>;
  rekey?: (el: HTMLElement) => Done;
};
const opened = box<AccessWindow | null>(null);
// The key on screen is shown once and was neither copied nor downloaded yet.
let unsaved = false;
const leave = async () =>
  !unsaved ||
  (await ask({
    title: T("Закрыть и потерять ключ?"),
    text: T("Ключ больше не покажут, а вы его не скопировали и не скачали. Если телефон уже отсканировал QR, окно можно закрыть."),
    ok: T("Закрыть"),
    cancel: T("Вернуться"),
    danger: true,
  }));
const close = () => {
  const change = opened.v?.result;
  unsaved = false;
  opened.set(null);
  // The window lies over the messages: this one has a button.
  if (change?.saved === false && unwritten()) {
    toast(T("Правка действует, но не записана в файл: перезапуск её отменит."), { action: saveAction() });
  }
};
/** Opens the window with a client's configuration or links: `result` as the server gave it, `note` under it,
 *  `once` — the key in it is shown only now. `null` closes. `again(host)` asks for the same with another
 *  address of the server, `rekey` issues a new key, `returnTo` is where the focus goes after. */
export async function openAccess(access: AccessWindow | null): Promise<void> {
  if (!(await leave())) {
    return;
  }
  if (!access) {
    close();
    return;
  }
  unsaved = !!access.once;
  opened.set(access);
}

export function Access(): JSX.Element {
  return (
    <Show when={opened.get()} keyed>
      {(x) => <Result x={x} />}
    </Show>
  );
}

// A client's configuration (QR, formats) or links.
function Result(props: { x: AccessWindow }): JSX.Element {
  const { x } = props,
    result = box(x.result),
    r = result.get;
  const [bad, setBad] = createSignal("");
  let field!: HTMLInputElement,
    failed = false,
    turn = 0,
    ready: Promise<void> = Promise.resolve(),
    kept = prefs.get(HOST) || "";
  onSettled(() => {
    const stay = (e: BeforeUnloadEvent) => {
      if (unsaved) {
        e.preventDefault();
      }
    };
    const back = () => void openAccess(null);
    addEventListener("beforeunload", stay);
    addEventListener("popstate", back);
    return () => {
      removeEventListener("beforeunload", stay);
      removeEventListener("popstate", back);
    };
  });
  const setHost = (value: string) => {
    const text = value.trim(),
      wrong = text && !reach(text),
      mine = ++turn,
      use = wrong ? kept : text;
    failed = false;
    setBad(wrong ? T("Нужен только домен или IP, без https:// и порта. Ниже пока прежний адрес.") : "");
    // «https» on the way to «https://…» looks like a name: a wrong end brings the former address back.
    if (use) {
      prefs.set(HOST, use);
    } else {
      prefs.del(HOST);
    }
    ready = sleep(300)
      .then(() => (mine === turn ? x.again(serverHost()) : null))
      .then(
        (next) => {
          if (next && mine === turn) {
            result.set(next);
          }
        },
        (error: unknown) => {
          if (mine === turn) {
            failed = true;
            setBad(problemOf(error).message);
          }
        },
      );
  };
  createEffect(offline, (off) => {
    if (!off && failed) {
      setHost(field.value);
    }
  });
  // What was typed in the address a moment ago has to be in what is taken away.
  const take = (fn: (r: ClientAnswer) => Done) => (e: Event) => {
    e.preventDefault();
    void ready
      .then(() => fn(result.v))
      .then(() => {
        unsaved = false;
      });
  };
  const Take = (p: { of: string; first?: boolean; label: string; text: (r: ClientAnswer) => string | undefined }): JSX.Element => (
    <button
      type="button"
      class="small"
      data-copy={p.of}
      autofocus={p.first}
      aria-label={p.label}
      onClick={take((r) => copyText(p.text(r) ?? ""))}
    >
      {T("Копировать")}
    </button>
  );
  const Private = (): JSX.Element => <For each={r().warnings || []}>{(w) => <p class="warn small">{explain(w).text}</p>}</For>;
  const hosts = () => [...new Set(r().links?.map((l) => l.host) ?? [r().host])].join(", ");
  const Address = (): JSX.Element => (
    <div class="access-host">
      <label for="server-host">{T("Адрес сервера")}</label>
      <Hint
        text={T(
          "Домен или IP, по которому клиенты найдут этот сервер снаружи. Запоминается в этом браузере и подставляется всем клиентам. Пустое поле — адрес выберет сам сервер.",
        )}
      />
      <input
        id="server-host"
        ref={(el) => {
          field = el;
          el.value = prefs.get(HOST) || "";
        }}
        placeholder={hosts()}
        autocomplete="off"
        autocapitalize="none"
        spellcheck={false}
        inputmode="url"
        aria-invalid={bad() ? "true" : undefined}
        aria-describedby="server-host-note"
        onInput={(e) => setHost(e.currentTarget.value)}
        onChange={() => {
          kept = prefs.get(HOST) || "";
        }}
      />
      <div id="server-host-note" aria-live="polite">
        <Show when={bad()}>
          <p class="bad small">{bad()}</p>
        </Show>
        <Private />
      </div>
    </div>
  );
  const file = () => (r().name || "wireguard").replaceAll(/[\\/:*?"<>|\s]+/g, "-") + ".conf";
  const label = (l: ClientLink) => (x.person ? l.tag : visible(l.name));
  return (
    <Modal id="client-result" title={x.title} guard={leave} returnTo={x.returnTo} onClose={close}>
      <div>
        <Show
          when={r().links}
          fallback={
            <>
              <Show when={x.once}>
                <p class="alert warn" id="key-once">
                  {T("Сохраните ключ сейчас: второй раз его не покажут. Скопируйте конфиг, скачайте файл или отсканируйте QR.")}
                </p>
              </Show>
              <Show when={!r().has_key}>
                <div class="alert warn" id="key-gone">
                  <div class="alert-text">
                    <b>{T("Ключа здесь нет: он показан один раз")}</b>
                    <br />
                    {T("Поэтому нет и QR. Подставьте сохранённый ключ вместо <PRIVATE_KEY> или выдайте новый: старый перестанет работать.")}
                    <Show when={x.rekey}>
                      <div class="actions">
                        <Act attrs={{ "data-window-rekey": "" }} busy={T("Выдаётся…")} onClick={(e) => x.rekey?.(e.currentTarget)}>
                          {T("Новый ключ")}
                        </Act>
                      </div>
                    </Show>
                  </div>
                </div>
              </Show>
              <Address />
              <Show when={r().formats?.qr}>
                <div class="qr" role="img" aria-label={T("QR-код с конфигом")} innerHTML={r().formats?.qr} />
              </Show>
              <For each={Object.entries(FORMATS)}>
                {([k, title]) => (
                  <Show
                    when={r().formats?.[k]}
                    fallback={
                      <Show when={r().unavailable?.[k]}>
                        <p class="muted">
                          {title}: {r().unavailable?.[k]}
                        </p>
                      </Show>
                    }
                  >
                    <details open={k === (r().formats?.wg ? "wg" : "awg")}>
                      <summary>
                        <span>{title}</span>{" "}
                        <Take of={k} first={k === "wg"} label={T("Копировать") + " " + title} text={(r) => r.formats?.[k]} />
                        <Show when={r().has_key && title.endsWith("(.conf)")}>
                          <button
                            type="button"
                            class="small"
                            data-download={k}
                            onClick={take((r) => download(r.formats?.[k] ?? "", file(), "text/plain"))}
                          >
                            {T("Скачать .conf")}
                          </button>
                        </Show>
                      </summary>
                      <pre class="mono">{r().formats?.[k]}</pre>
                    </details>
                  </Show>
                )}
              </For>
            </>
          }
        >
          <Address />
          <div>
            <For each={r().links} keyed={(l) => l.tag + "/" + l.name}>
              {(l, i) => (
                <details open={r().links?.length === 1}>
                  <summary>
                    <b>{label(l())}</b>
                    <Show when={x.person}>
                      <span class="tag">{l().type}</span>
                    </Show>
                    <Show when={!l().enabled}>
                      <span class="tag warn">{T("отключён")}</span>
                    </Show>{" "}
                    <Take
                      of={l().tag}
                      first={l().link === result.v.links?.[0].link}
                      label={T("Копировать ссылку") + " " + label(l())}
                      text={(r) => r.links?.[i()].link}
                    />
                  </summary>
                  <div class="qr" role="img" aria-label={T("QR-код со ссылкой") + " " + label(l())} innerHTML={l().qr} />
                  <pre class="mono">{l().link}</pre>
                </details>
              )}
            </For>
          </div>
          <Show when={x.person && (r().links?.length ?? 0) > 1}>
            <details>
              <summary>
                <span>{T("Все ссылки одним текстом")}</span> <Take of="all" label={T("Копировать все ссылки")} text={(r) => r.text} />
              </summary>
              <p class="muted small">{T("Если приложение не понимает общий QR, отсканируйте ссылки по одной.")}</p>
              <Show when={r().qr}>
                <div class="qr" role="img" aria-label={T("QR-код со всеми ссылками")} innerHTML={r().qr} />
              </Show>
              <pre class="mono">{r().text}</pre>
            </details>
          </Show>
          <details>
            <summary>
              <span>{T("Подписка (base64)")}</span> <Take of="subscription" label={T("Копировать подписку")} text={(r) => r.subscription} />
            </summary>
            <pre class="mono">{r().subscription}</pre>
          </details>
        </Show>
        <Show when={x.note}>
          <p class="muted">{x.note}</p>
        </Show>
      </div>
    </Modal>
  );
}
