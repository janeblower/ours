import { Show, createSignal } from "solid-js";
import { T } from "./i18n.js";
import { auth, live, login, notice, snap } from "./store.js";
import { tokenOf } from "./util.js";
import { inked } from "./yaml-ink.js";
import { keepFocus, locked } from "./ui/act.js";
import { Copy } from "./ui/kit.jsx";
import { Logo, Notice, Prefs } from "./App.jsx";

const HASH = "ours generate password-hash";
const USERS = `admin:
  listen: 127.0.0.1:9090
  users:
    - username: admin
      password_hash: "$argon2id$v=19$…"
`;
// btoa takes only Latin-1, and a name or a password may be in any script.
const basicOf = (name, password) => "Basic " + btoa(String.fromCharCode(...new TextEncoder().encode(`${name}:${password}`)));

function NoLink() {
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
export function Login() {
  let token, name, password;
  const [checking, setChecking] = createSignal(false),
    [shown, setShown] = createSignal(false);
  const basic = () => auth.get()?.kind === "users";
  // No answer is told here too: the page's own message is hidden while the form is up.
  const changed = () => auth.get()?.text === T("Вход изменился: войдите по имени.");
  const error = () => {
    if (notice.get()?.lost) return notice.get().message;
    return !basic() && changed() ? T("Вход изменился: теперь нужен токен из вывода процесса.") : auth.get()?.text;
  };
  const ended = () => auth.get()?.text === T("Вход закончился: войдите снова.");
  // A field is wrong only when what was typed in it was refused; `other` — the text about the other field.
  const invalid = (other) => String(!!auth.get()?.text && !notice.get()?.lost && !changed() && !ended() && auth.get().text !== other);
  const say = (text, field) => {
    auth.set({ ...auth.v, text });
    field.focus();
  };
  // Not `run`: it reads the page again after a failure, without the credentials, and that clears the reason.
  const submit = async (e) => {
    e.preventDefault();
    if (checking() || locked()) return;
    if (notice.v?.lost) notice.set(null);
    let value;
    if (basic()) {
      if (!name.value.trim()) return say(T("Введите имя."), name);
      if (!password.value) return say(T("Введите пароль."), password);
      value = basicOf(name.value.trim(), password.value);
    } else {
      value = tokenOf(token.value);
      if (!value) return say(T("Вставьте ссылку или токен."), token);
    }
    const back = keepFocus(e.submitter, ".modal-box");
    auth.set({ ...auth.v, text: "" });
    setChecking(true);
    await login(value);
    setChecking(false);
    if (!auth.v) return back();
    const field = basic() ? password : token;
    field?.focus();
    field?.select();
  };
  const focus = (el) => requestAnimationFrame(() => el.focus());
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
        <form id="auth" class="card" onSubmit={submit}>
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
                aria-pressed={String(shown())}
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
