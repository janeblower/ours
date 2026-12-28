import { For, Show, createEffect, createSignal, flush } from "solid-js";
import { T } from "./i18n.ts";
import { action, api, box, demo, draft, model, previewed, preview, run, setDraft, snap, toast, view } from "./store.ts";
import { visible, flag, closest, holds, problemOf, sure, placeOf } from "./util.ts";
import { pathKeys } from "./yaml-edit.ts";
import { CONTINUING, exits, GROUP_TYPES, showNew, yamlIndex } from "./graph.ts";
import { Act, Modal } from "./ui/kit.tsx";
import { ErrorText, openYamlAt } from "./Config.tsx";
import { readVless } from "./vless-link.ts";
import type { JSX } from "@solidjs/web";
import type { Children, ConfigView, DraftStep, Entity, Path, Problem } from "./types.ts";
import type { FoundObject } from "./graph.ts";

type Kind = "reality" | "home" | "outbound" | "group" | "rule" | "adblock" | "copy";
type Adding = { kind: Kind; from: FoundObject };
type Value = string | Array<string>;
type Values = Record<string, Value>;
type FieldSpec = {
  key: string;
  label: string;
  value: (a: ConfigView) => Value;
  numeric?: boolean;
  area?: boolean;
  /** An error is shown while it is typed. */
  soon?: boolean;
  target?: boolean;
  members?: boolean;
  placeholder?: string;
  hint?: string;
  note?: (v: string) => string;
  check: (v: string, a: ConfigView, chosen: Array<string>) => string;
};
/** A step of the draft; `at` — the object to point at when it is not the path. */
type Change = DraftStep & { path: Path; at?: string };
type Text = Record<string, string>;
type Form = {
  title: string;
  menu?: string;
  about: string;
  fields: (a: ConfigView, from: FoundObject) => Array<FieldSpec>;
  follow?: (v: Text, key: string, a: ConfigView) => Text | undefined;
  make: (v: Text, a: ConfigView, from: FoundObject, chosen: Array<string>) => Change | Array<Change> | Promise<Change>;
  done: (v: Text) => string;
};
const NOTHING: FoundObject = { id: "", path: "", value: "" };
const adding = box<Adding | null>(null);
const known = () => draft.v === snap.v?.source || previewed.v?.source === draft.v;
/** Opens a form: the names and ports it must not take are those of the last checked draft. */
async function start(form: Adding) {
  // With a mistake in the draft the form opens on what was known before; it says so when it is sent.
  if (!known()) {
    await preview().catch(() => {});
  }
  adding.set(form);
}
/** Starts adding a thing: inbound (reality or home), outbound, group, rule or adblock. */
export const openAdd = (kind: "inbound" | Kind = "inbound"): Promise<void> =>
  start({ kind: kind === "inbound" ? (view.v === "clients" ? "reality" : "home") : kind, from: NOTHING });

const tags = (...lists: Array<Array<{ tag?: string }> | undefined>) => lists.flatMap((l) => (l || []).map((o) => o.tag ?? ""));
type Names = (c: ConfigView) => Array<string>;
const inboundNames: Names = (c) => [...tags(c.inbounds, c.endpoints), "dns"],
  outboundNames: Names = (c) => [...tags(c.outbounds, c.endpoints), ...Object.keys(c.subscriptions || {})];
const NAMES: Record<string, Names> = {
  inbounds: inboundNames,
  outbounds: outboundNames,
  endpoints: (c) => [...inboundNames(c), ...outboundNames(c)],
  groups: outboundNames,
  subscriptions: outboundNames,
  rule_sets: (c) => tags(c.route?.rule_set),
  "dns.upstreams": (c) => tags(c.dns?.servers),
  lists: (c) => Object.keys(c.adblock?.lists || {}),
};
const free = (name: string, used: Array<string>) => {
  let n = name;
  for (let i = 2; used.includes(n); i++) {
    n = `${name}-${i}`;
  }
  return n;
};
const portOf = (v: string | undefined) => +(/(\d+)$/.exec(v ?? "")?.[1] || 0);
const ports = (c: ConfigView) =>
  new Map<number, string>([
    [portOf(c.admin?.listen), "admin"],
    ...[...c.inbounds, ...c.endpoints].flatMap((o): Array<[number, string]> => (o.listen_port ? [[o.listen_port, o.tag]] : [])),
  ]);
const freePort = (c: ConfigView, ...wanted: Array<number>) => {
  const used = ports(c);
  let p = wanted.find((p) => !used.has(p)) || (wanted.at(-1) ?? 1);
  while (used.has(p)) {
    p++;
  }
  return String(p);
};

const DOMAIN = /^(?=.{1,253}$)([\p{L}\d_]([\p{L}\d_-]*[\p{L}\d])?\.)+[\p{L}\d-]{2,}$/u,
  IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const isUrl = (v: string) => {
  try {
    return /^https?:$/.test(new URL(v).protocol);
  } catch {
    return false;
  }
};
const isIpv6 = (v: string) => {
  try {
    return v.includes(":") && !!new URL(`http://[${v}]`);
  } catch {
    return false;
  }
};
const hostPort = (host: string, port: string | number) => `${host.includes(":") && !host.startsWith("[") ? `[${host}]` : host}:${port}`;
const sites = (text: string) =>
  text
    .split(/[\s,;]+/)
    .filter(Boolean)
    .map((s) =>
      s
        .replace(/^\w+:\/\//, "")
        .replace(/[/?#:].*$/, "")
        .replace(/^\*?\./, "")
        .toLowerCase(),
    );

const BAD_NAME = /[*?[\]{}/]/;
const nameField = (section: string, name: string): FieldSpec => ({
  key: "name",
  label: T("Имя"),
  value: (a) => free(name, NAMES[section](a)),
  check: (v, a) =>
    !v.trim()
      ? T("Введите имя.")
      : v.trim().length > 64
        ? T("Имя длиннее 64 знаков.")
        : BAD_NAME.test(v)
          ? T("В имени нельзя ставить * ? [ ] { } и /")
          : v.trim() === "defaults" || NAMES[section](a).includes(v.trim())
            ? T`Имя «${v.trim()}» уже занято.`
            : "",
});
const portField = (label: string, ...wanted: Array<number>): FieldSpec => ({
  key: "port",
  label,
  numeric: true,
  value: (a) => freePort(a, ...wanted),
  check: (v, a) =>
    !/^\d+$/.test(v.trim()) || +v < 1 || +v > 65_535
      ? T("Порт — число от 1 до 65535.")
      : ports(a).has(+v)
        ? T`Порт ${+v} уже занят: ${ports(a).get(+v)}.`
        : "",
});
const addressField: FieldSpec = {
  key: "address",
  label: T("Адрес этого роутера в домашней сети"),
  value: () => "10.0.0.1",
  check: (v) =>
    !IPV4.test(v.trim()) && !isIpv6(v.trim())
      ? T("Нужен IP-адрес, например 10.0.0.1.")
      : /^[0.:]+$/.test(v.trim())
        ? T("Это все адреса сразу, и внешний тоже. Укажите адрес роутера в домашней сети, например 10.0.0.1.")
        : "",
};
const server = (o: Entity) => !GROUP_TYPES.includes(o.type) && o.type !== "direct" && !o.listen_port;

// Each form: what it asks and the changes of the YAML it makes. `path` is where the new thing stands.
const FORMS: Record<Kind, Form> = {
  reality: {
    title: T("Вход для клиентов: VLESS + REALITY"),
    menu: T("Вход для клиентов (VLESS + REALITY)"),
    about: T("Для телефонов и компьютеров вне дома. Своего домена и сертификата не нужно. Ключи и UUID создаст сервер."),
    fields: () => [
      nameField("inbounds", "reality"),
      portField(T("Порт"), 443, 8443, 2053, 2083),
      {
        key: "site",
        label: T("Сайт, под который маскируется сервер"),
        value: () => "www.example.com",
        hint: T("Чужой сайт с TLS 1.3, который открывается с этого сервера."),
        check: (v) => (DOMAIN.test(v.trim()) ? "" : T("Нужен домен, например www.example.com.")),
      },
      { key: "client", label: T("Имя первого клиента"), value: () => "phone", check: (v) => (v.trim() ? "" : T("Введите имя.")) },
    ],
    async make(v) {
      const k = await api<{ private_key: string; short_id: string; uuid: string }>("generate", { for: "reality" });
      return {
        path: ["inbounds", v.name],
        value: {
          vless: {
            listen: ":" + v.port,
            users: [{ name: v.client, uuid: k.uuid, flow: "xtls-rprx-vision" }],
            tls: { sni: v.site, reality: { handshake: { server: v.site + ":443" }, private_key: k.private_key, short_id: [k.short_id] } },
          },
        },
      };
    },
    done: (v) =>
      T`Вход «${v.name}» с готовыми ключами — в черновике. После «Применить» ссылка для клиента «${v.client}» будет в разделе «Клиенты».`,
  },
  home: {
    title: T("Вход для домашней сети"),
    about: T("Прокси HTTP и SOCKS5 на одном порту, без пароля. Указывайте адрес домашней сети, а не внешний."),
    fields: () => [nameField("inbounds", "home"), addressField, portField(T("Порт"), 1080, 1081, 1082)],
    make: (v) => ({ path: ["inbounds", v.name], value: { mixed: { listen: hostPort(v.address, v.port) } } }),
    done: (v) => T`Вход «${v.name}» — в черновике. После «Применить» укажите на устройствах прокси ${hostPort(v.address, v.port)}.`,
  },
  outbound: {
    title: T("Сервер по ссылке vless://"),
    about: T("Ссылку даёт владелец сервера или его панель. Она разбирается здесь и никуда не отправляется."),
    fields: () => [
      {
        key: "link",
        label: T("Ссылка"),
        area: true,
        soon: true,
        value: () => "",
        placeholder: "vless://…@198.51.100.10:443?security=reality&…",
        check: (v) => {
          try {
            readVless(v);
            return "";
          } catch (error) {
            return problemOf(error).message;
          }
        },
        note: (v) => {
          try {
            return readVless(v).about;
          } catch {
            return "";
          }
        },
      },
      nameField("outbounds", "server"),
    ],
    follow: (v, key, a) => {
      if (key === "link") {
        try {
          return { name: free(readVless(v.link).name || "server", NAMES.outbounds(a)) };
        } catch {
          // The field says what is wrong with the link.
        }
      }
      return undefined;
    },
    make: (v) => ({ path: ["outbounds", v.name], value: readVless(v.link).block }),
    done: (v) => T`Сервер «${v.name}» — в черновике. Трафик пойдёт через него, когда его выберет правило или группа.`,
  },
  group: {
    title: T("Группа с автовыбором"),
    about: T("Сама выбирает из серверов тот, который отвечает быстрее, и меняет его, когда он упал."),
    fields: () => [
      nameField("groups", "fastest"),
      {
        key: "members",
        label: T("Серверы"),
        members: true,
        value: () => [],
        check: (_, __, chosen) => (chosen.length > 1 ? "" : T("Выберите хотя бы два сервера.")),
      },
      {
        key: "url",
        label: T("Адрес для проверки задержки"),
        value: () => "http://probe.example.net/generate_204",
        check: (v) => (isUrl(v.trim()) ? "" : T("Нужен адрес, который начинается с http:// или https://")),
      },
    ],
    make: (v, _, __, members) => ({
      path: ["groups", v.name],
      value: { members, rank: { delay: { probe: { url: v.url, interval: "1m" } } } },
    }),
    done: (v) => T`Группа «${v.name}» — в черновике. Чтобы трафик шёл через неё, укажите её в правиле.`,
  },
  rule: {
    title: T("Правило: сайт → выход"),
    about: T("Правило встанет первым и сработает раньше остальных. Место меняется в графе."),
    fields: () => [
      {
        key: "sites",
        label: T("Сайты"),
        area: true,
        value: () => "",
        placeholder: "example.org, video.example.com",
        hint: T("Через пробел, запятую или с новой строки. Поддомены входят."),
        check: (v) => {
          const all = sites(v),
            bad = all.find((s) => !DOMAIN.test(s) || IPV4.test(s));
          return !all.length
            ? T("Введите хотя бы один сайт.")
            : bad
              ? T`Это не домен: ${bad}. Адреса и другие условия пишутся в YAML.`
              : "";
        },
      },
      { key: "to", label: T("Куда"), target: true, value: () => "", check: (v) => (v ? "" : T("Выберите выход.")) },
    ],
    make(v, a) {
      const rules = a.route?.rules || [],
        places = rules.map((_, i) => yamlIndex(`route.rules[${i}]`)),
        [kind, name] = [v.to.slice(0, v.to.indexOf(":")), v.to.slice(v.to.indexOf(":") + 1)],
        all = [...new Set(sites(v.sites))];
      // After the steps that only look at a connection, `do: sniff`: they give the later rules the domain.
      const index = places.find((p, i) => p !== null && !CONTINUING.route.includes(rules[i].action ?? "")) ?? undefined,
        last = Math.max(-1, ...places.map(Number));
      return {
        op: "append",
        path: ["route", "rules"],
        index,
        at: `route.rules[${index ?? last + 1}]`,
        value: { match: { domain_suffix: all.length > 1 ? all : all[0] }, to: kind === "block" ? "block" : { [kind]: name } },
      };
    },
    done: () => T("Правило — в черновике. Новые соединения пойдут по нему после «Применить»."),
  },
  adblock: {
    title: T("Блокировка рекламы"),
    about: T("Фильтрует запросы DNS по списку, как AdGuard Home. Работает для устройств, у которых этот роутер указан как DNS."),
    fields: (a) => [
      nameField("lists", "base"),
      {
        key: "url",
        label: T("Адрес списка"),
        value: () => "https://lists.example.org/base.txt",
        hint: T("Список в формате AdGuard или hosts. Обновляется раз в 12 часов."),
        check: (v) => (isUrl(v.trim()) ? "" : T("Нужен адрес, который начинается с http:// или https://")),
      },
      // Without a DNS section there is nothing to filter.
      ...(a.dns
        ? []
        : [
            {
              ...addressField,
              hint: T("Секции dns в конфиге нет, она появится вместе со списком. По этому адресу роутер будет отвечать на DNS."),
            },
            {
              key: "upstream",
              label: T("Обычный DNS-сервер"),
              value: () => "192.0.2.53",
              check: (v: string) => (IPV4.test(v.trim()) ? "" : T("Нужен IP-адрес, например 192.0.2.53.")),
            },
          ]),
    ],
    make: (v, a) => [
      ...(a.dns
        ? []
        : [
            {
              path: ["dns"],
              value: { listen: hostPort(v.address, 53), upstreams: { isp: { udp: v.upstream } }, final: { upstream: "isp" } },
            },
          ]),
      { path: ["adblock", "lists", v.name], value: { url: v.url, update: "12h" } },
    ],
    done: (v) => T`Список «${v.name}» — в черновике. После «Применить» он загрузится, счётчики — в разделе Adblock.`,
  },
  copy: {
    title: T("Дублировать"),
    about: T("Копия попадёт в черновик. Ключи, пароли и пользователи копируются как есть."),
    fields: (a, from) => {
      const [section, name] = split(from.path),
        listens = listenOf(a, from);
      return [nameField(section, name), ...(listens ? [portField(T("Порт: у копии он свой"), Number(listens.listen_port) + 1)] : [])];
    },
    make(v, a, from) {
      const [section] = split(from.path),
        path = [...section.split("."), v.name],
        at = path.join("."),
        listens = listenOf(a, from),
        block = [...path, listens?.type ?? ""];
      return [
        { path, value: from.value, at },
        ...(!listens
          ? []
          : section === "endpoints"
            ? [{ path: [...block, "listen_port"], value: +v.port, at }]
            : [{ path: [...block, "listen"], value: JSON.stringify(hostPort(listens.listen || "", v.port)), at }]),
      ];
    },
    done: (v) => T`Копия «${v.name}» — в черновике.`,
  },
};
const split = (path: string): [section: string, name: string] => {
  const k = pathKeys(path);
  return [k.slice(0, -1).join("."), String(k.at(-1))];
};
/** The object with a port of its own that `from` is, if it is one. */
function listenOf(c: ConfigView, from: FoundObject) {
  const [section, name] = split(from.path);
  return section === "inbounds" || section === "endpoints" ? c[section].find((o) => o.tag === name && o.listen_port) : undefined;
}

/** Copies an object of the graph: a rule at once, right after itself; what has a name asks for a new one. */
export function duplicate(from: FoundObject): void {
  const rule = /^(.*\.rules)\[(\d+)\]$/.exec(from.path);
  if (!rule) {
    void start({ kind: "copy", from });
    return;
  }
  void action(async () => {
    await put([{ op: "append", path: rule[1].split("."), index: +rule[2] + 1, at: `${rule[1]}[${+rule[2] + 1}]`, value: from.value }]);
    toast(T("Копия правила — в черновике, сразу за ним. Измените её: пока правила одинаковы, до второго дело не доходит."));
  });
}

// Puts the changes in the draft in one step of «Отменить правку» and points at the new thing.
// False when `wanted` says no by then: the form was closed while the answer was on its way.
async function put(changes: Array<Change>, wanted = () => true) {
  const { source } = await api<{ source: string }>("draft", {
    source: draft.v,
    steps: changes.map(({ at, ...step }) => ({ op: "set", ...step })),
  });
  if (!wanted()) {
    return false;
  }
  setDraft(source);
  adding.set(null);
  await preview();
  const last = sure(changes.at(-1)),
    at = last.at || last.path.join("."),
    id = Object.entries(model.v?.objects || {}).find(([, o]) => o.path === at)?.[0];
  if (id) {
    showNew(id.replace(/^endpoint\[/, "outbound["));
  } else {
    await openYamlAt(at);
  }
  return true;
}

function AddForm(props: { a: Adding }): JSX.Element {
  const { kind, from } = props.a,
    form = FORMS[kind],
    read = () => sure(model.v).config,
    all = read(),
    fields = form.fields(all, from);
  const [values, setValues] = createSignal<Values>(Object.fromEntries(fields.map((f) => [f.key, f.value(all)])));
  const [errors, setErrors] = createSignal<Text>({}),
    [error, setError] = createSignal<Problem | null>(null);
  const touched = new Set<string>();
  let el!: HTMLFormElement,
    tried = false;
  const textOf = (v: Values): Text => Object.fromEntries(Object.entries(v).flatMap(([k, x]) => (typeof x === "string" ? [[k, x]] : []))),
    chosenOf = (v: Values) => Object.values(v).find((x) => Array.isArray(x)) ?? [];
  const errorsOf = (v: Values): Text => {
    const text = textOf(v),
      chosen = chosenOf(v);
    const found: Text = {};
    for (const f of fields) {
      const error = f.check(text[f.key] ?? "", read(), chosen);
      if (error) {
        found[f.key] = error;
      }
    }
    return found;
  };
  const set = (key: string, value: Value) => {
    touched.add(key);
    const next: Values = { ...values(), [key]: value };
    const more = form.follow?.(textOf(next), key, all);
    if (more) {
      for (const [k, v] of Object.entries(more)) {
        if (!touched.has(k)) {
          next[k] = v;
        }
      }
    }
    setValues(next);
    setError(null);
    const found = errorsOf(next);
    setErrors(
      Object.fromEntries(Object.entries(found).filter(([k]) => tried || (k === key && !!fields.find((f) => f.key === k)?.soon && !!value))),
    );
    flush();
  };
  const submit = (e: SubmitEvent) => {
    e.preventDefault();
    tried = true;
    const wanted: Values = Object.fromEntries(Object.entries(values()).map(([k, x]) => [k, typeof x === "string" ? x.trim() : x])),
      v = textOf(wanted),
      found = errorsOf(wanted);
    setErrors(found);
    setError(null);
    flush();
    const first = fields.find((f) => found[f.key]);
    if (first) {
      el.querySelector<HTMLElement>(`[data-field="${first.key}"] :is(input,textarea,select)`)?.focus();
      return;
    }
    void run(e.submitter, async () => {
      try {
        if (!(await put([await form.make(v, read(), from, chosenOf(wanted))].flat(), () => adding.v === props.a))) {
          return;
        }
      } catch (error_) {
        const failed = problemOf(error_);
        // The form is gone: closed by hand, or the draft was changed and only its check failed.
        if (adding.v !== props.a) {
          if (known()) {
            return;
          }
          throw failed;
        }
        failed.shown = true;
        if (/listens on port|address already in use/.test(failed.raw || failed.detail || "") && "port" in v) {
          setErrors({ port: failed.detail || failed.message });
        } else {
          // A place in the text is worth a link only when the draft had the mistake before this form, and it is the place in the draft.
          const own =
            failed.line && !known()
              ? await api("preview", { source: draft.v }).then(
                  () => null,
                  (error__: unknown) => (problemOf(error__).line ? problemOf(error__) : null),
                )
              : null;
          if (adding.v === props.a) {
            setError(own ? Object.assign(own, { own: true }) : failed);
          }
        }
        throw failed;
      }
      toast(form.done(v));
    });
  };
  return (
    <Modal
      id="add-window"
      title={kind === "copy" ? `${form.title}: ${visible(split(from.path)[1])}` : form.title}
      returnTo="#add"
      onClose={() => adding.set(null)}
      foot={
        <>
          <button type="button" onClick={() => adding.set(null)}>
            {T("Отмена")}
          </button>
          <Act type="submit" class="primary" id="add-ok" busy={T("Проверяется…")} attrs={{ form: "add-form" }}>
            {T("Добавить в черновик")}
          </Act>
        </>
      }
    >
      <form id="add-form" class="add-form" novalidate ref={(e) => (el = e)} onSubmit={submit}>
        <p class="muted">{form.about}</p>
        <For each={fields}>{(f) => <Field f={f} value={values()[f.key]} error={errors()[f.key]} onChange={(v) => set(f.key, v)} />}</For>
        <Show when={error()}>
          {(e) => (
            <p
              class="bad"
              role="alert"
              onClick={(x) => {
                if (closest(x, "[data-line]")) {
                  adding.set(null);
                }
              }}
            >
              {e().own ? (
                <>
                  {T("Сначала исправьте черновик.")} <ErrorText error={e()} />
                </>
              ) : (
                e().detail || e().message
              )}
            </p>
          )}
        </Show>
      </form>
    </Modal>
  );
}

type FieldProps = { f: FieldSpec; value: Value; error?: string; onChange: (v: Value) => void };
function Field(props: FieldProps): JSX.Element {
  const { f } = props,
    id = "add-" + f.key,
    help = id + "-help";
  const text = () => (typeof props.value === "string" ? props.value : "");
  const common = () => ({ id, "aria-invalid": props.error ? ("true" as const) : undefined, "aria-describedby": help });
  const below = () => (
    <span id={help} class={props.error ? "bad" : "muted"} role={props.error ? "alert" : undefined}>
      {props.error || f.note?.(text()) || f.hint || ""}
    </span>
  );
  if (f.members) {
    return (
      <Members f={f} value={Array.isArray(props.value) ? props.value : []} onChange={props.onChange} help={help}>
        {below()}
      </Members>
    );
  }
  return (
    <div class="add-field" data-field={f.key}>
      <label for={id}>{f.label}</label>
      {f.area ? (
        <textarea
          {...common()}
          rows="3"
          spellcheck={false}
          placeholder={f.placeholder}
          value={text()}
          onInput={(e) => props.onChange(e.currentTarget.value)}
        />
      ) : f.target ? (
        <Target value={text()} onChange={props.onChange} attrs={common()} />
      ) : (
        <input
          {...common()}
          type="text"
          inputmode={f.numeric ? "numeric" : undefined}
          autocomplete="off"
          spellcheck={false}
          value={text()}
          onInput={(e) => props.onChange(e.currentTarget.value)}
        />
      )}
      {below()}
    </div>
  );
}
type Attrs = { id: string; "aria-invalid"?: "true"; "aria-describedby": string };
function Target(props: { value: string; attrs: Attrs; onChange: (v: string) => void }): JSX.Element {
  const all = exits(model.v?.config),
    groups = all.filter((o) => GROUP_TYPES.includes(o.type)),
    rest = all.filter((o) => !GROUP_TYPES.includes(o.type) && !o.listen_port);
  return (
    <select {...props.attrs} value={props.value} onChange={(e) => props.onChange(e.currentTarget.value)}>
      <option value="">{T("Выберите…")}</option>
      <option value="block:">{T("Заблокировать")}</option>
      <Show when={groups.length}>
        <optgroup label={T("Группы")}>
          <For each={groups}>{(o) => <option value={"group:" + o.tag}>{visible(o.tag)}</option>}</For>
        </optgroup>
      </Show>
      <optgroup label={T("Выходы")}>
        <For each={rest}>{(o) => <option value={"outbound:" + o.tag}>{visible(o.tag)}</option>}</For>
      </optgroup>
    </select>
  );
}
type MembersProps = Children & { f: FieldSpec; value: Array<string>; help: string; onChange: (v: Array<string>) => void };
function Members(props: MembersProps): JSX.Element {
  const all = exits(model.v?.config)
      .filter(server)
      .map((o) => o.tag),
    [text, setText] = createSignal("");
  const shown = () => all.filter((t) => t.toLowerCase().includes(text().trim().toLowerCase()));
  const toggle = (tag: string, on: boolean) => props.onChange(on ? [...props.value, tag] : props.value.filter((t) => t !== tag));
  return (
    <fieldset class="add-field" data-field={props.f.key} aria-describedby={props.help}>
      <legend>
        {props.f.label}
        {props.value.length ? ` · ${props.value.length}` : ""}
      </legend>
      <Show
        when={all.length > 1}
        fallback={
          <p>
            {T("Для автовыбора нужны хотя бы два сервера.")}{" "}
            <button type="button" class="link" onClick={() => void openAdd("outbound")}>
              {T("Добавить сервер")}
            </button>
          </p>
        }
      >
        <Show when={all.length > 12}>
          <input
            type="search"
            aria-label={T("Найти сервер")}
            placeholder={T("Найти сервер")}
            value={text()}
            onInput={(e) => setText(e.currentTarget.value)}
          />
        </Show>
        <div class="add-members">
          <For each={shown()}>
            {(tag) => (
              <label class="chk">
                <input type="checkbox" checked={props.value.includes(tag)} onChange={(e) => toggle(tag, e.currentTarget.checked)} />
                <span>{visible(tag)}</span>
              </label>
            )}
          </For>
        </div>
      </Show>
      {props.children}
    </fieldset>
  );
}

const MENU: Array<Kind> = ["reality", "home", "outbound", "group", "rule", "adblock"];
export function AddMenu(): JSX.Element {
  const [open, setOpen] = createSignal(false);
  let wrap!: HTMLSpanElement;
  const items = () => [...wrap.querySelectorAll<HTMLElement>("[role=menuitem]")];
  const close = () => {
    setOpen(false);
    flush();
    wrap.querySelector("button")?.focus();
  };
  createEffect(open, (on) => {
    if (!on) {
      return;
    }
    const list = sure(wrap.querySelector<HTMLElement>(".menu-list")),
      over = list.getBoundingClientRect().right - document.documentElement.clientWidth + 8;
    if (over > 0) {
      list.style.left = -over + "px";
    }
    items()[0]?.focus();
    const away = (e: PointerEvent) => {
      if (!holds(wrap, e.target)) {
        setOpen(false);
      }
    };
    document.addEventListener("pointerdown", away);
    return () => document.removeEventListener("pointerdown", away);
  });
  const keysOf = (e: KeyboardEvent) => {
    if (!open()) {
      return;
    }
    const all = items(),
      i = placeOf(all, document.activeElement),
      steps: Record<string, number | undefined> = { ArrowDown: i + 1, ArrowUp: i < 0 ? -1 : i - 1, Home: 0, End: -1 },
      to = steps[e.key];
    if (e.key === "Escape") {
      e.preventDefault();
      close();
    } else if (to !== undefined) {
      e.preventDefault();
      all.at(to % all.length)?.focus();
    }
  };
  return (
    <span
      class="menu"
      id="add-menu"
      ref={(el) => (wrap = el)}
      onKeyDown={keysOf}
      onFocusOut={(e) => {
        if (e.relatedTarget && !holds(wrap, e.relatedTarget)) {
          setOpen(false);
        }
      }}
    >
      <button type="button" id="add" aria-haspopup="menu" aria-expanded={flag(open())} disabled={demo()} onClick={() => setOpen(!open())}>
        + {T("Добавить")}
      </button>
      <Show when={open()}>
        <span class="menu-list" role="menu" aria-label={T("Добавить")}>
          <For each={MENU}>
            {(kind) => (
              <button
                type="button"
                class="ghost"
                role="menuitem"
                tabindex="-1"
                data-add={kind}
                onClick={() => {
                  close();
                  void openAdd(kind);
                }}
              >
                {FORMS[kind].menu || FORMS[kind].title}
              </button>
            )}
          </For>
        </span>
      </Show>
      <Show when={adding.get()} keyed>
        {(a) => <AddForm a={a} />}
      </Show>
    </span>
  );
}
