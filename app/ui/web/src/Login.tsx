import { Show, createSignal } from "solid-js";
import { T } from "./i18n.ts";
import { auth, live, login, notice, snap } from "./store.ts";
import { tokenOf, flag } from "./util.ts";
import { inked } from "./yaml-ink.ts";
import { keepFocus, locked } from "./ui/act.ts";
import { Copy } from "./ui/kit.tsx";
import { Logo, Notice, Prefs } from "./App.tsx";
import type { JSX } from "@solidjs/web";

const HASH = "ours generate password-hash";
const USERS = `admin:
  listen: 127.0.0.1:9090
  users:
    - username: admin
      password_hash: "$argon2id$v=19$…"
`;
// btoa takes only Latin-1, and a name or a password may be in any script.
const basicOf = (name: string, password: string) =>
  "Basic " + btoa(String.fromCharCode(...new TextEncoder().encode(`${name}:${password}`)));

function NoLink(): JSX.Element {
  return (
    <details id="no-link">
      <summary>{T("Нет ссылки?")}</summary>
      <p>
        {T("На OpenWrt она в журнале:")} <code>logread -e Dashboard</code>.{" "}
        {T("Под systemd токен в журнал не пишется. Настройте вход по имени:")}
      </p>
      <ol>
        <li>
          {T("Получите на сервере хеш пароля:")}
          <div class="copy-row">
            <code>{HASH}</code>
            <Copy text={HASH} label={T("Копировать команду")} />
          </div>
        </li>
        <li>
          {T("Впишите его в раздел")} <code>admin</code> {T("файла")} <code>/etc/ours/config.yaml</code>:<pre innerHTML={inked(USERS)} />
          <Copy text={USERS} label={T("Копировать пример")} />
        </li>
        <li>
          {T("Перезапустите ours:")} <code>systemctl restart ours</code>
        </li>
      </ol>
    </details>
  );
}

// Over the page when it has data: the draft and what is on screen stay under the form.
export function Login(): JSX.Element {
  let token!: HTMLInputElement, name!: HTMLInputElement, password!: HTMLInputElement;
  const [checking, setChecking] = createSignal(false),
    [shown, setShown] = createSignal(false);
  const basic = () => auth.get()?.kind === "users";
  // No answer is told here too: the page's own message is hidden while the form is up.
  const changed = () => auth.get()?.text === T("Вход изменился: войдите по имени.");
  const error = () => {
    if (notice.get()?.lost) {
      return notice.get()?.message;
    }
    return !basic() && changed() ? T("Вход изменился: теперь нужен токен из вывода процесса.") : auth.get()?.text;
  };
  const ended = () => auth.get()?.text === T("Вход закончился: войдите снова.");
  // A field is wrong only when what was typed in it was refused; `other` — the text about the other field.
  const invalid = (other?: string) =>
    flag(!!auth.get()?.text && !notice.get()?.lost && !changed() && !ended() && auth.get()?.text !== other);
  const tell = (text: string) => auth.set({ kind: auth.v?.kind ?? "token", text });
  const say = (text: string, field: HTMLElement) => {
    tell(text);
    field.focus();
  };
  // Not `run`: it reads the page again after a failure, without the credentials, and that clears the reason.
  const submit = async (e: SubmitEvent) => {
    e.preventDefault();
    if (checking() || locked()) {
      return;
    }
    if (notice.v?.lost) {
      notice.set(null);
    }
    let value: string;
    if (basic()) {
      if (!name.value.trim()) {
        say(T("Введите имя."), name);
        return;
      }
      if (!password.value) {
        say(T("Введите пароль."), password);
        return;
      }
      value = basicOf(name.value.trim(), password.value);
    } else {
      value = tokenOf(token.value);
      if (!value) {
        say(T("Вставьте ссылку или токен."), token);
        return;
      }
    }
    const back = keepFocus(e.submitter, ".modal-box");
    tell("");
    setChecking(true);
    await login(value);
    setChecking(false);
    if (!auth.v) {
      back();
      return;
    }
    const field = basic() ? password : token;
    field.focus();
    field.select();
  };
  const focus = (el: HTMLElement) => requestAnimationFrame(() => el.focus());
  return (
    <div class={["login", { over: !!snap.get() }]}>
      <Show
        when={auth.get()}
        fallback={
          <>
            <Notice />
            <p class="muted" id="connecting">
              {live.get().text}
            </p>
          </>
        }
      >
        <form id="auth" class="card" onSubmit={(e) => void submit(e)}>
          <Logo mark />
          <h3>{T("Подключение к ours")}</h3>
          <Show
            when={basic()}
            fallback={
              <>
                <p class="muted">
                  {T("Откройте ссылку")} <code>Dashboard: http://…/#token=…</code> {T("из вывода процесса или вставьте её сюда целиком.")}
                </p>
                <input
                  id="token"
                  ref={(el) => {
                    token = el;
                    focus(el);
                  }}
                  type="password"
                  autocomplete="off"
                  placeholder={T("Ссылка или токен")}
                  aria-label={T("Ссылка или токен")}
                  aria-describedby="auth-error"
                  aria-invalid={invalid()}
                />
              </>
            }
          >
            <p class="muted">
              {T("Войдите как пользователь из")} <code>admin.users</code> {T("с ролью")} <code>admin</code>.
            </p>
            <input
              id="auth-name"
              ref={(el) => {
                name = el;
                focus(el);
              }}
              autocomplete="username"
              autocapitalize="none"
              spellcheck="false"
              placeholder={T("Имя")}
              aria-label={T("Имя")}
              aria-describedby="auth-error"
              aria-invalid={invalid(T("Введите пароль."))}
            />
            <div class="password">
              <input
                id="auth-password"
                ref={(el) => (password = el)}
                type={shown() ? "text" : "password"}
                autocomplete="current-password"
                autocapitalize="none"
                spellcheck="false"
                placeholder={T("Пароль")}
                aria-label={T("Пароль")}
                aria-describedby="auth-error"
                aria-invalid={invalid(T("Введите имя."))}
              />
              <button
                type="button"
                id="show-password"
                class="small"
                aria-pressed={flag(shown())}
                aria-label={T("Показать пароль")}
                onClick={() => setShown(!shown())}
              >
                {shown() ? T("Скрыть") : T("Показать")}
              </button>
            </div>
          </Show>
          <p class="bad" role="alert" id="auth-error">
            {error()}
          </p>
          <button
            type="submit"
            id="login"
            class="primary"
            disabled={locked()}
            aria-busy={checking() ? "true" : undefined}
            aria-disabled={checking() ? "true" : undefined}
          >
            <Show when={checking()} fallback={T("Подключиться")}>
              <span class="spin" aria-hidden="true" />
              {T("Проверяется…")}
            </Show>
          </button>
          <Show when={!basic()}>
            <NoLink />
          </Show>
          <Prefs id="login-prefs" />
        </form>
      </Show>
    </div>
  );
}
