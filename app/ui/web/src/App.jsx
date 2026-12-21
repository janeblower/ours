import { For, Show, createMemo, createSignal } from 'solid-js';
import { T, LANG, setLang } from './i18n.js';
import { snap, view, live, notice, toastBox, auth, stale, busy, paused, togglePause, theme, cycleTheme, login, logout, leave, getToken, demo, dirty } from './store.js';
import { maximizeGraph, openConfig } from './graph.js';
import { Overview } from './Overview.jsx';
import { Config, ErrorText } from './Config.jsx';
import { Connections } from './Connections.jsx';
import { Events } from './Events.jsx';
import { Clients } from './Clients.jsx';
import { Adblock } from './Adblock.jsx';

const ICONS = {
  overview: () => <><rect x="3" y="3" width="7" height="7" rx="1.5" /><rect x="14" y="3" width="7" height="7" rx="1.5" /><rect x="3" y="14" width="7" height="7" rx="1.5" /><rect x="14" y="14" width="7" height="7" rx="1.5" /></>,
  config: () => <><circle cx="6" cy="6" r="2.5" /><circle cx="6" cy="18" r="2.5" /><circle cx="18" cy="12" r="2.5" /><path d="M8.5 6h3a3 3 0 0 1 3 3M8.5 18h3a3 3 0 0 0 3-3" /></>,
  connections: () => <path d="M4 7h13l-3-3M20 17H7l3 3" />,
  adblock: () => <path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z" />,
  events: () => <path d="M5 6h14M5 12h14M5 18h9" />,
  clients: () => <><circle cx="9" cy="8" r="3.5" /><path d="M3 20c.5-3.5 3-5.5 6-5.5s5.5 2 6 5.5M16 4.5a3.5 3.5 0 0 1 0 7M18 14.8c1.8.7 3 2.5 3.3 5.2" /></>,
  more: () => <><circle cx="5" cy="12" r="1.3" /><circle cx="12" cy="12" r="1.3" /><circle cx="19" cy="12" r="1.3" /></>,
};
export const Icon = props => <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">{ICONS[props.name]()}</svg>;

export const TITLES = { overview: T('Обзор'), config: T('Конфиг'), connections: T('Соединения'), adblock: 'Adblock', events: T('События'), clients: T('Клиенты') };
const hasAdblock = () => !!snap.get()?.modules?.includes('adblock');
const tabs = () => ['overview', 'config', 'connections', ...(hasAdblock() ? ['adblock'] : []), 'events', 'clients'];

export function tab(name) {
  if (name !== 'config') maximizeGraph(false);
  if (name === 'config') openConfig(false);
  else view.set(name);
}

function count(name) {
  const s = snap.get();
  if (!s) return '';
  if (name === 'connections') return s.total_live || '';
  if (name === 'config') return dirty() ? <><span aria-hidden="true">●</span><span class="vh">{T('черновик изменён')}</span></> : '';
  if (name === 'events') return s.errors || '';
  return '';
}

function Nav(props) {
  const keys = e => {
    const items = [...e.currentTarget.querySelectorAll('[role=tab]')], i = items.indexOf(e.target);
    if (i < 0) return;
    const [prev, next] = props.horizontal ? ['ArrowLeft', 'ArrowRight'] : ['ArrowUp', 'ArrowDown'];
    const target = e.key === 'Home' ? items[0] : e.key === 'End' ? items.at(-1) : e.key === prev ? items[(i + items.length - 1) % items.length] : e.key === next ? items[(i + 1) % items.length] : null;
    if (!target) return;
    e.preventDefault(); target.focus(); target.click();
  };
  return (
    <nav class="tabs" role="tablist" aria-label={T('Разделы')} aria-orientation={props.horizontal ? 'horizontal' : 'vertical'} onKeyDown={keys}>
      <For each={props.items}>{name => (
        <button type="button" role="tab" id={'tab-' + name} data-tab={name} aria-controls={name} aria-selected={String(view.get() === name)} tabindex={view.get() === name ? 0 : -1} onClick={() => tab(name)}>
          <Icon name={name} /><span class="label">{TITLES[name]}</span><span class="n">{count(name)}</span>
        </button>
      )}</For>
    </nav>
  );
}

const THEME_NAMES = { system: T('Как в системе'), light: T('Светлая'), dark: T('Тёмная') };
// The language is set by reloading the page: a draft not applied is lost, so it is asked first.
function changeLang(lang) {
  if (lang === LANG) return;
  if (dirty() && !demo() && !confirm(T('Черновик не применён и пропадёт при смене языка. Сменить язык?'))) return;
  leave();
  setLang(lang);
}
function Prefs(props) {
  return (
    <div class="prefs">
      <button type="button" id={props.sheet ? undefined : 'theme-toggle'} class="icon-btn" title={T('Тема: ') + THEME_NAMES[theme.get()]} aria-label={T('Тема: ') + THEME_NAMES[theme.get()] + T('. Переключить тему')} onClick={cycleTheme}>
        {theme.get() === 'light' ? '☀' : theme.get() === 'dark' ? '☾' : '◐'}
      </button>
      <div class="seg" role="group" aria-label={T('Язык')}>
        <button type="button" class={{ on: LANG === 'ru' }} aria-pressed={String(LANG === 'ru')} onClick={() => changeLang('ru')}>RU</button>
        <button type="button" class={{ on: LANG === 'en' }} aria-pressed={String(LANG === 'en')} onClick={() => changeLang('en')}>EN</button>
      </div>
    </div>
  );
}

function liveText() {
  const l = live.get();
  if (l.kind !== 'on') return l.text;
  return paused.get() ? T('Обновления на паузе') : T('Подключён · ') + l.at.toLocaleTimeString(LANG);
}
function Live() {
  return <span id="live" role="status" class={live.get().kind}><span class="dot" />{liveText()}</span>;
}
// On a narrow screen the side panel is hidden: the state of the link and the revision show here.
function TopLive() {
  const rev = () => snap.get() ? T('ревизия ') + String(snap.get().revision).split('-')[0] : '';
  return <span class={['top-live', live.get().kind]} title={liveText() + (rev() ? ' · ' + rev() : '')}><span class="dot" /><span class="vh">{liveText()}</span></span>;
}

export function PauseButton() {
  return <button type="button" data-pause class="ghost" aria-pressed={String(paused.get())} title={T('Приостановить обновление')} onClick={togglePause}>{paused.get() ? '▶ ' + T('Продолжить') : '❚❚ ' + T('Пауза')}</button>;
}
export const DemoChip = () => <Show when={demo()}><span class="status warn demo-chip" title={T('10 синтетических соединений. Трассы рассчитаны explain; изменения не применяются к прокси.')}>{T('Демо')}</span></Show>;

export function Notice() {
  return (
    <Show when={notice.get()}>{n => (
      <div id="notice" role="alert" class="alert bad">
        <ErrorText error={n()} />
      </div>
    )}</Show>
  );
}

// A section: its title and actions on one line, then its content.
export function Page(props) {
  return (
    <section id={props.name} class={['view', props.class]} role="tabpanel" aria-labelledby={'tab-' + props.name} hidden={view.get() !== props.name}>
      <header class="top"><h2>{TITLES[props.name]}</h2>{props.top}<TopLive /></header>
      <div class="body">
        <Show when={view.get() === props.name}><Notice /></Show>
        {props.children}
      </div>
    </section>
  );
}

function Login() {
  let input;
  return (
    <div class={['login', { over: !!snap.get() }]}>
      <Show when={auth.get()} fallback={<><Notice /><p class="muted">{T('Подключение…')}</p></>}>
        <form id="auth" class="card" onSubmit={e => { e.preventDefault(); login(input.value); }}>
          <svg class="logo" viewBox="0 0 22 22" aria-hidden="true"><circle cx="11" cy="11" r="9" /><circle cx="11" cy="11" r="3.2" /></svg>
          <h3>{T('Подключение к ours')}</h3>
          <p class="muted">{T('Откройте ссылку')} <code>Dashboard: http://…/#token=…</code> {T('из вывода процесса или вставьте токен. Под systemd токен в журнал не пишется: задайте пользователей в')} <code>admin.users</code>.</p>
          <p class="bad" role="alert" id="auth-error">{auth.get()}</p>
          <input id="token" ref={el => { input = el; requestAnimationFrame(() => el.focus()); }} type="password" autocomplete="off" placeholder={T('Токен')} aria-label={T('Токен')} aria-describedby="auth-error" aria-invalid={String(!!getToken())} />
          <button id="login" class="primary" type="submit">{T('Подключиться')}</button>
        </form>
      </Show>
    </div>
  );
}

function MobileBar() {
  const [open, setOpen] = createSignal(false);
  const first = createMemo(() => tabs().slice(0, 4));
  const rest = createMemo(() => tabs().slice(4));
  let more;
  const go = name => { setOpen(false); tab(name); };
  const close = () => { setOpen(false); more?.focus(); };
  const keys = e => {
    if (e.key === 'Escape') { e.preventDefault(); close(); return; }
    const items = [...e.currentTarget.querySelectorAll('button')], i = items.indexOf(document.activeElement);
    const step = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0;
    if (!step) return;
    e.preventDefault();
    items[(i + step + items.length) % items.length]?.focus();
  };
  return (
    <div class="mobile">
      <Show when={open()}>
        <div class="backdrop" onClick={() => setOpen(false)} />
        <div class="sheet" role="menu" ref={el => requestAnimationFrame(() => el.querySelector('button')?.focus())} onKeyDown={keys}
          onFocusOut={e => { if (!e.currentTarget.contains(e.relatedTarget) && e.relatedTarget !== more) setOpen(false); }}>
          <For each={rest()}>{name => <button type="button" role="menuitem" class={{ on: view.get() === name }} onClick={() => go(name)}><Icon name={name} />{TITLES[name]}<span class="n">{count(name)}</span></button>}</For>
          <Prefs sheet />
        </div>
      </Show>
      <nav class="tabbar" aria-label={T('Разделы')}>
        <For each={first()}>{name => <button type="button" class={{ on: view.get() === name }} aria-current={view.get() === name ? 'page' : undefined} onClick={() => go(name)}><Icon name={name} /><span>{TITLES[name]}</span></button>}</For>
        <button type="button" ref={el => more = el} class={{ on: rest().includes(view.get()) }} aria-haspopup="menu" aria-expanded={String(open())} onClick={() => setOpen(!open())}><Icon name="more" /><span>{T('Ещё')}</span></button>
      </nav>
    </div>
  );
}

export function App() {
  return (
    <>
      <div class={['app', { signin: !snap.get() }]}>
        <aside>
          <div class="brand">
            <svg class="logo" viewBox="0 0 22 22" aria-hidden="true"><circle cx="11" cy="11" r="9" /><circle cx="11" cy="11" r="3.2" /></svg>
            <b>ours</b>
            <span class="ver" title={snap.get()?.version}>{(snap.get()?.version || '').replace(/^ours\s+/, '').split(/\s/)[0]}</span>
          </div>
          <Show when={snap.get()}><Nav items={tabs()} /></Show>
          <div class="foot">
            <Show when={snap.get() && !demo() && getToken()}>
              <button type="button" id="logout" class="ghost" title={T('Забыть токен в этой вкладке')} onClick={() => { if (!dirty() || confirm(T('Черновик не применён и пропадёт. Выйти?'))) logout(); }}>{T('Выйти')}</button>
            </Show>
            <Live />
            <span id="revision" class="rev">{snap.get() ? T('ревизия ') + String(snap.get().revision).split('-')[0] : ''}</span>
            <Prefs />
          </div>
        </aside>
        <main class={{ stale: stale.get() }} aria-busy={busy.get() ? 'true' : undefined}>
          <Show when={snap.get()} fallback={<Login />}>
            <Show when={auth.get()}><Login /></Show>
            <Overview />
            <Config />
            <Connections />
            <Show when={hasAdblock()}><Adblock /></Show>
            <Events />
            <Clients />
          </Show>
        </main>
      </div>
      <Show when={snap.get()}><MobileBar /></Show>
      <Show when={toastBox.get()}>{t => <div id="toast" role="status" class={{ bad: t().bad }}>{t().text}</div>}</Show>
    </>
  );
}
