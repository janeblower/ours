import { For, Show, createEffect, createSignal } from "solid-js";
import { T, counted } from "./i18n.ts";
import { view, live, snap, api, toast, ask, run, demo, explain, offline, saveAction } from "./store.ts";
import { ago, bytes, visible, problemOf, sure } from "./util.ts";
import { Act, Empty, Hint, locked } from "./ui/kit.tsx";
import { Access, atHost, isIpv6, openAccess } from "./Access.tsx";
import type { AccessWindow } from "./Access.tsx";
import { goConnections } from "./Connections.tsx";
import { openAdd } from "./Add.tsx";
import { Page } from "./App.tsx";
import type { JSX } from "@solidjs/web";
import type { Client, ClientAnswer, ClientEndpoint } from "./types.ts";

const LONGEST = 64;
const IPV4 = /^((25[0-5]|2[0-4]\d|1?\d?\d)(\.(?!$)|$)){4}$/;
const idOf = (c: Client): string => c.name || c.public_key || "";
const titleOf = (c: Client) => (c.name ? visible(c.name) : idOf(c).slice(0, 12) + "…");
const closedText = (n: number) =>
  n === 0 ? T("открытых сеансов не было") : n === 1 ? T("закрыт 1 сеанс") : T`закрыто ${counted(n, T("сеанс"), T("сеанса"), T("сеансов"))}`;
const cutText = ({ sessions = 0, closed = 0 }: ClientAnswer) =>
  closedText(sessions) + (closed > sessions ? " · " + T`всего закрыто соединений: ${closed}` : "");
// What was changed is in the file already when the running version was the file's.
const say = (text: string, r: ClientAnswer) =>
  toast(
    [
      text,
      r.saved === false && !r.warnings?.some((w) => w.startsWith("not saved: ")) && T("не записано в файл"),
      ...(r.warnings || []).map((w) => explain(w).text),
    ]
      .filter(Boolean)
      .join(" · "),
    { action: r.saved ? undefined : saveAction() },
  );
// An answer that did not come in time: a new revision tells that the change was made.
// A client without a name goes by its place, so the server is told which list it was picked from.
let listed: string | undefined;
const change = (path: string, body: object, revision = listed) => {
  const was = sure(snap.v).revision;
  return api<ClientAnswer>("clients/" + path, { ...body, revision }, { check: (s) => s.revision !== was });
};

type Spot = { tag: string; type: string; on: boolean };
type Reload = () => Promise<void>;
type RowProps = { c: Client; e: ClientEndpoint; free: boolean; places: Array<Spot>; reload: Reload };
function Row(props: RowProps): JSX.Element {
  const c = () => props.c,
    tag = () => props.e.tag,
    wg = () => props.e.type === "wireguard",
    off = () => !props.free;
  const mine = (attr: string) => `[data-endpoint="${CSS.escape(tag())}"] [data-client="${CSS.escape(idOf(c()))}"] [${attr}]`;
  const full = (what: string) => `${what} ${titleOf(c())} · ${tag()}`;
  const links = () => (wg() ? 0 : props.places.filter((p) => p.type !== "wireguard").length);
  const state = () =>
    !c().enabled
      ? T("отключён")
      : c().online
        ? T("в сети")
        : c().seen_ms
          ? ago(Number(c().seen_ms), snap.get()?.now_ms)
          : T("с запуска не подключался");
  const elsewhere = () => {
    const rest = props.places.filter((p) => p.on && p.tag !== tag()).map((p) => p.tag);
    return rest.length ? " " + T`Доступ через ${rest.join(", ")} останется.` : "";
  };
  // Any change of its clients makes a WireGuard endpoint anew.
  const others = () =>
    wg() && props.e.clients.length > 1 ? " " + T("Открытые соединения остальных клиентов этого входа закроются, туннели останутся.") : "";
  // Without a name a client goes by its key, which a new one replaces.
  const show = (r: ClientAnswer, more: Partial<AccessWindow>) =>
    openAccess({
      title: `${wg() ? T("Конфиг") : T("Ссылка")} · ${titleOf(c())}`,
      result: r,
      returnTo: mine("data-open"),
      again: (host) =>
        api<ClientAnswer>("clients/export", { tag: tag(), name: c().name || r.public_key, host, private_key: r.private_key }),
      ...more,
    });
  const open = async () => {
    const seen = listed;
    await show(await atHost((host) => api<ClientAnswer>("clients/export", { tag: tag(), name: idOf(c()), host })), {
      rekey: off() ? undefined : (el) => rekey(el, seen),
    });
  };
  const openAll = async () => {
    const links = (host: string | undefined) => api<ClientAnswer>("clients/export", { name: c().name, host });
    await openAccess({
      title: T`Все ссылки ${titleOf(c())}`,
      result: await atHost(links),
      again: links,
      person: true,
      returnTo: mine("data-all"),
    });
  };
  const rekey = async (el: HTMLElement, seen = listed) => {
    if (
      !(await ask({
        title: T`Выдать ${titleOf(c())} новый ключ?`,
        text:
          T("Прежний ключ сразу перестанет работать, открытые сеансы закроются. Новый нужно будет перенести на устройство.") +
          elsewhere() +
          others(),
        ok: T("Выдать новый ключ"),
        danger: true,
      }))
    ) {
      return;
    }
    void run(el, async () => {
      const r = await atHost((host) => change("rekey", { tag: tag(), client: idOf(c()), host }, seen));
      await props.reload();
      void show(r, { once: wg(), returnTo: mine("data-rekey") });
      say(T`Новый ключ для ${titleOf(c())} · ${cutText(r)}`, r);
    });
  };
  const remove = async (el: HTMLElement) => {
    const name = titleOf(c()),
      seen = listed;
    if (
      !(await ask({
        title: T`Удалить клиента ${name}?`,
        text: T("Он больше не сможет подключиться, открытые сеансы закроются.") + elsewhere() + others(),
        ok: T("Удалить"),
        danger: true,
      }))
    ) {
      return;
    }
    void run(el, async () => {
      const r = await change("remove", { tag: tag(), client: idOf(c()) }, seen);
      await props.reload();
      say(T`Удалён ${name} · ${cutText(r)}`, r);
    });
  };
  const toggle = async (el: HTMLInputElement) => {
    const on = el.checked,
      seen = listed;
    // The switch follows the server, not the press.
    el.checked = c().enabled;
    if (
      !on &&
      !(await ask({
        title: T`Отключить ${titleOf(c())}?`,
        text: T("Открытые сеансы закроются, новых не будет. Ключ сохранится: доступ можно включить обратно.") + elsewhere() + others(),
        ok: T("Отключить"),
        danger: true,
      }))
    ) {
      return;
    }
    void run(el, async () => {
      const r = await change("enable", { tag: tag(), client: idOf(c()), enabled: on }, seen);
      await props.reload();
      say(on ? T`${titleOf(c())} снова может подключаться` : T`Отключён ${titleOf(c())} · ${cutText(r)}`, r);
    });
  };
  return (
    <tr data-client={idOf(c())} class={{ off: !c().enabled }}>
      <td class="who">
        <div class="who-in">
          <span class={["dot", { on: c().online }]} />
          <div>
            <button
              type="button"
              class="link"
              title={T("Показать соединения")}
              aria-label={full(T("Соединения"))}
              onClick={() => goConnections({ client: idOf(c()), inbound: tag() })}
            >
              {titleOf(c())}
            </button>
            <span class="sub">
              {state()}
              <Show when={c().connections}> · {counted(c().connections, T("соединение"), T("соединения"), T("соединений"))}</Show>
            </span>
          </div>
        </div>
      </td>
      <Show when={wg()}>
        <td class="mono muted net">
          {(c().addresses || []).join(", ")}
          <span class="sub key" title={c().public_key}>
            {c().public_key}
          </span>
        </td>
      </Show>
      <td class="used">
        ↓ {bytes(c().down)} <span class="muted">↑ {bytes(c().up)}</span>
      </td>
      <td class="may">
        <input
          type="checkbox"
          class="switch"
          data-switch={tag()}
          checked={c().enabled}
          disabled={off() || locked() || offline()}
          aria-label={full(T("Доступ"))}
          onChange={(e) => void toggle(e.currentTarget)}
        />
      </td>
      <td class="r do">
        <div class="row-acts">
          <Act
            attrs={{ "data-open": "", [wg() ? "data-export" : "data-links"]: tag(), "data-name": c().name }}
            label={full(wg() ? T("Конфиг") : T("Ссылка"))}
            busy={T("Открывается…")}
            run={open}
          >
            {wg() ? T("Конфиг") : T("Ссылка")}
          </Act>
          <Show when={links() > 1}>
            <Act
              attrs={{ "data-all": c().name }}
              label={T`Все ссылки ${titleOf(c())} (${links()})`}
              busy={T("Открывается…")}
              run={openAll}
            >{T`Все ссылки (${links()})`}</Act>
          </Show>
          <Act
            attrs={{ "data-rekey": tag() }}
            disabled={off()}
            label={full(T("Новый ключ"))}
            busy={T("Выдаётся…")}
            onClick={(e) => rekey(e.currentTarget)}
          >
            {T("Новый ключ")}
          </Act>
          <Act
            class="ghost danger"
            attrs={{ "data-remove": tag() }}
            disabled={off()}
            label={full(T("Удалить"))}
            busy={T("Удаляется…")}
            onClick={(e) => remove(e.currentTarget)}
          >
            {T("Удалить")}
          </Act>
        </div>
      </td>
    </tr>
  );
}

// The address that clients of a WireGuard inbound will ask for names.
function Dns(props: { e: ClientEndpoint; free: boolean; reload: Reload }): JSX.Element {
  const [bad, setBad] = createSignal("");
  let field!: HTMLInputElement, known: string | undefined;
  // The list is read every two seconds: only a new value replaces what is being typed.
  createEffect(
    () => props.e.dns || "",
    (dns) => {
      if (dns !== known) {
        field.value = known = dns;
      }
    },
  );
  const save = (ev: SubmitEvent) => {
    ev.preventDefault();
    const sent = field.value,
      list = sent.split(/[\s,]+/).filter(Boolean);
    if (!list.every((a) => IPV4.test(a) || isIpv6(a))) {
      setBad(T("Нужен IP-адрес, например 10.77.0.1. Несколько — через запятую."));
      field.focus();
      return;
    }
    setBad("");
    void run(ev.submitter, async () => {
      const r = await change("dns", { tag: props.e.tag, dns: list.join(", ") });
      known = r.dns || "";
      if (field.value === sent) {
        field.value = known;
      }
      await props.reload();
      say(r.dns ? T("DNS записан и попадёт в новые конфиги") : T("DNS убран: в новых конфигах строки не будет"), r);
    });
  };
  const id = () => "dns-" + props.e.tag;
  return (
    <form class="client-dns" onSubmit={save}>
      <label for={id()}>{T("DNS для клиентов")}</label>
      <Hint
        text={T(
          "Кого устройство спросит об именах сайтов, пока включён туннель. Обычно это адрес самого сервера в туннеле; ours должен принимать DNS на нём (dns.listen). Уже выданные конфиги не меняются.",
        )}
      />
      <input
        id={id()}
        ref={(el) => (field = el)}
        placeholder={T("не задан")}
        autocomplete="off"
        autocapitalize="none"
        spellcheck={false}
        disabled={!props.free}
        aria-invalid={bad() ? "true" : undefined}
        aria-describedby={id() + "-note"}
        onInput={() => setBad("")}
      />
      <Act type="submit" busy={T("Сохраняется…")} disabled={!props.free}>
        {T("Сохранить")}
      </Act>
      <span id={id() + "-note"} class={bad() ? "bad small" : "muted small"} role={bad() ? "alert" : undefined}>
        {bad() || (props.e.dns ? "" : T("Без DNS бывает так: «подключено, а сайты не открываются»."))}
      </span>
    </form>
  );
}

function Endpoint(props: { e: ClientEndpoint; placesOf: (name: string) => Array<Spot>; reload: Reload }): JSX.Element {
  const e = () => props.e,
    wg = () => e().type === "wireguard",
    free = () => typeof e().writable !== "string" && !demo();
  const refusal = () => {
    const { writable } = e();
    return typeof writable === "string" ? writable : "";
  };
  const [bad, setBad] = createSignal("");
  let field!: HTMLInputElement;
  const refuse = (text: string) => {
    setBad(text);
    field.focus();
  };
  const add = (ev: SubmitEvent) => {
    ev.preventDefault();
    const name = field.value.trim();
    if (!name) {
      refuse(T("Введите имя."));
      return;
    }
    if (Array.from(name).length > LONGEST) {
      refuse(T("Имя длиннее 64 знаков."));
      return;
    }
    setBad("");
    void run(ev.submitter, async () => {
      let r: ClientAnswer;
      try {
        r = await atHost((host) => change("add", { tag: e().tag, name, host }));
      } catch (error_) {
        const error = problemOf(error_);
        if (!/^(a client named|name:)/.test(error.raw || "")) {
          throw error;
        }
        refuse(error.message);
        return;
      }
      if (field.value.trim() === name) {
        field.value = "";
      }
      await props.reload();
      void openAccess({
        title: `${wg() ? T("Конфиг") : T("Ссылка")} · ${visible(name)}`,
        result: r,
        once: wg(),
        again: (host) => api<ClientAnswer>("clients/export", { tag: e().tag, name, host, private_key: r.private_key }),
      });
    });
  };
  const openLinks = async () => {
    const links = (host: string | undefined) => api<ClientAnswer>("clients/export", { tag: e().tag, host });
    await openAccess({
      title: `${T("Ссылки")} · ${e().tag}`,
      result: await atHost(links),
      again: links,
      returnTo: `[data-links-all="${CSS.escape(e().tag)}"]`,
    });
  };
  return (
    <div class="card" data-endpoint={e().tag}>
      <header>
        <h3>{e().tag}</h3>
        <span class="tag">{e().type}</span>
        <span class="muted online">
          {e().config_file ? e().config_file + " · " : ""}
          {e().clients.length ? T`в сети ${e().clients.filter((c) => c.online).length} из ${e().clients.length}` : T("клиентов нет")}
        </span>
        <span class="sp" />
        <Show when={!wg() && e().clients.length > 1}>
          <Act attrs={{ "data-links-all": e().tag }} label={T("Ссылки всех") + " · " + e().tag} busy={T("Открывается…")} run={openLinks}>
            {T("Ссылки всех")}
          </Act>
        </Show>
        <form class="inline client-add" novalidate onSubmit={add}>
          <input
            ref={(el) => (field = el)}
            name="name"
            placeholder={T("Имя клиента")}
            aria-label={T("Имя клиента") + " · " + e().tag}
            autocomplete="off"
            autocapitalize="none"
            spellcheck={false}
            disabled={!free()}
            aria-invalid={bad() ? "true" : undefined}
            aria-describedby={"add-note-" + e().tag}
            onInput={() => setBad("")}
          />
          <Act type="submit" class="primary" label={T("Добавить клиента") + " · " + e().tag} busy={T("Добавляется…")} disabled={!free()}>
            {T("Добавить")}
          </Act>
          <span id={"add-note-" + e().tag} class="bad small add-note" role="alert">
            {bad()}
          </span>
        </form>
      </header>
      <Show when={refusal()}>{(why) => <p class="pad bad">{explain(why()).text}</p>}</Show>
      <Show
        when={e().clients.length}
        fallback={
          <p class="empty">
            {T(
              "Здесь пока никого. Введите имя человека или устройства и нажмите «Добавить»: ключ создаст сервер, а настройки с QR откроются сразу.",
            )}
          </p>
        }
      >
        <table class="client-table" aria-label={T("Клиенты") + " · " + e().tag}>
          <thead>
            <tr>
              <th scope="col">{T("Клиент")}</th>
              <Show when={wg()}>
                <th scope="col">{T("Адрес и ключ")}</th>
              </Show>
              <th scope="col">{T("Трафик с запуска")}</th>
              <th scope="col">{T("Доступ")}</th>
              <th scope="col">
                <span class="vh">{T("Действия")}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            <For each={e().clients} keyed={idOf}>
              {(c) => <Row c={c()} e={e()} free={free()} places={props.placesOf(c().name)} reload={props.reload} />}
            </For>
          </tbody>
        </table>
      </Show>
      <Show when={wg()}>
        <Dns e={e()} free={free()} reload={props.reload} />
      </Show>
    </div>
  );
}

export function Clients(): JSX.Element {
  const [list, setList] = createSignal<Array<ClientEndpoint> | null>(null),
    [failed, setFailed] = createSignal("");
  let asked = 0,
    shown = 0;
  // Answers may come out of order: an older one never replaces a newer.
  const read = async () => {
    const n = ++asked,
      { revision } = sure(snap.v),
      got = await api<Array<ClientEndpoint>>("clients");
    if (n > shown) {
      shown = n;
      listed = revision;
      setList(got);
    }
  };
  // After a change the next poll makes up for an answer that did not come: a key shown once must not be lost for it.
  const reload = () =>
    read().catch((error: unknown) => {
      setFailed(problemOf(error).message);
    });
  // Read again after every poll, so the figures live and the list comes by itself when the link is back.
  createEffect(
    () => [view.get(), live.get(), snap.get()?.revision],
    ([v, l]) => {
      if (v === "clients" && l.kind === "on") {
        void reload();
      }
    },
  );
  const placesOf = (name: string) =>
    name
      ? (list() ?? []).flatMap((e) => e.clients.filter((c) => c.name === name).map((c) => ({ tag: e.tag, type: e.type, on: c.enabled })))
      : [];
  return (
    <Page name="clients">
      <Access />
      <Show
        when={list()}
        fallback={<p class="muted">{offline() ? T("Связи нет. Список появится сам, когда она вернётся.") : failed() || T("Загрузка…")}</p>}
      >
        <div id="client-list" class="stack">
          <For
            each={list() ?? []}
            keyed={(e) => e.tag}
            fallback={
              <div class="card">
                <Empty
                  why={T(
                    "Здесь будут люди и устройства, которым вы дали доступ. Для этого нужен вход для клиентов: VLESS, Hysteria2, TUIC или WireGuard.",
                  )}
                >
                  <button type="button" onClick={() => void openAdd("inbound")}>
                    {T("Добавить вход для клиентов")}
                  </button>
                </Empty>
              </div>
            }
          >
            {(e) => <Endpoint e={e()} placesOf={placesOf} reload={reload} />}
          </For>
        </div>
      </Show>
    </Page>
  );
}
