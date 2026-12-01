import { For, Show, createMemo, createSignal } from 'solid-js';
import { T, LANG } from './i18n.js';
import { snap } from './store.js';
import { Page, PauseButton, tab } from './App.jsx';
import { showConnection } from './Connections.jsx';

const [level, setLevel] = createSignal('');
const [filter, setFilter] = createSignal('');
const LEVELS = [['', T('Все')], ['ERROR', T('Ошибки')], ['WARN', T('Предупреждения')], ['INFO', T('Инфо')], ['DEBUG', T('Отладка')]];

export function eventFilter(id) {
  setLevel(''); setFilter('[' + id + ']');
  tab('events');
}

export function Events() {
  const events = createMemo(() => {
    const l = level(), f = filter().toLowerCase();
    return snap.get().events.filter(e => (!l || e.level === l) && e.message.toLowerCase().includes(f));
  });
  const known = createMemo(() => new Set(snap.get().connections.map(c => c.id)));
  // `[id]` opens the connection while the tracker still holds it.
  const Message = props => {
    const m = () => /^\[(\d+)\](.*)$/s.exec(props.text);
    return (
      <Show when={m() && known().has(m()[1])} fallback={props.text}>
        <button type="button" class="link mono" data-conn={m()[1]} onClick={() => showConnection(m()[1])}>[{m()[1]}]</button>{m()[2]}
      </Show>
    );
  };
  return (
    <Page name="events" top={<><span class="sp" /><PauseButton /></>}>
      <div class="bar">
        <div class="seg scroll" role="group" id="event-level" aria-label={T('Уровень')}>
          <For each={LEVELS}>{([k, name]) => <button type="button" data-level={k} class={{ on: level() === k }} aria-pressed={String(level() === k)} onClick={() => setLevel(k)}>{name}</button>}</For>
        </div>
        <label class="search"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5" /><path d="M16 16l4 4" /></svg>
          <input id="event-filter" type="search" aria-label={T('Поиск')} placeholder={T('ID соединения, тег, ошибка')} value={filter()} onInput={e => setFilter(e.currentTarget.value)} />
        </label>
      </div>
      <div id="event-rows" class="card">
        <For each={events()} fallback={<p class="empty">{T('Событий по этому фильтру нет.')}</p>}>{e => {
          const t = new Date(e.time_ms);
          return (
            <div class="event">
              <Show when={e.time_ms} fallback={<span />}><time datetime={t.toISOString()} title={t.toLocaleString(LANG)}>{t.toLocaleTimeString(LANG)}</time></Show>
              <span class={['lvl', { bad: e.level === 'ERROR', warn: e.level === 'WARN' }]}>{e.level}</span>
              <span class="message mono"><Message text={e.message} /></span>
            </div>
          );
        }}</For>
      </div>
    </Page>
  );
}
