import { For, Show, createEffect, createSignal, onSettled } from 'solid-js';
import { T, LANG, counted } from './i18n.js';
import { snap, draft, view, paused, busy, action, api, toast, setDraft, preview, apply } from './store.js';
import { num } from './util.js';
import { openConfig } from './graph.js';
import { Page } from './App.jsx';

const ms = micros => micros < 1000 ? T('<1 мс') : num(Math.round(micros / 1000)) + T(' мс');
const quote = text => "'" + String(text).replace(/'/g, "''") + "'";
const RESULTS = { answered: T('ответ'), blocked: T('заблокирован'), blocked_cname: T('заблокирован по CNAME'), allowed: T('белый список'), rewritten: T('переписан'), not_checked: T('не проверялся'), failed: T('ошибка') };
const listName = name => name === 'rules' ? T('Свои правила') : name;
function ago(seconds) {
  if (!seconds) return '—';
  const d = (snap.v?.now_ms ?? Date.now()) / 1000 - seconds;
  if (d < 90) return T('только что');
  if (d < 5400) return Math.round(d / 60) + T(' мин назад');
  if (d < 129600) return Math.round(d / 3600) + T(' ч назад');
  return Math.round(d / 86400) + T(' дн назад');
}
const every = s => s % 86400 === 0 ? T('каждые ') + s / 86400 + T(' дн') : s % 3600 === 0 ? T('каждые ') + s / 3600 + T(' ч') : T('каждые ') + Math.round(s / 60) + T(' мин');
const PERIODS = [[86400, T('24 ч')], [604800, T('7 дн')], [2592000, T('30 дн')]];
const VIEWS = [['stats', T('Сводка')], ['log', T('Журнал')], ['lists', T('Списки и правила')], ['clients', T('Клиенты')], ['settings', T('Настройки')]];

const [sub, setSub] = createSignal('stats');
const [period, setPeriod] = createSignal(86400);
const [status, setStatus] = createSignal(null);
const [stats, setStats] = createSignal(null);
const [log, setLog] = createSignal(null);
const [query, setQuery] = createSignal({ search: '', result: 'all', client: '' });
const [logPaused, setLogPaused] = createSignal(false);

async function load() {
  if (!snap.v?.modules?.includes('adblock')) return;
  const q = query();
  const [s, st, l] = await Promise.all([
    api('adblock/status'),
    api('adblock/stats?period=' + period()),
    logPaused() && log() ? log() : api(`adblock/log?limit=500&search=${encodeURIComponent(q.search)}&result=${q.result}&client=${encodeURIComponent(q.client)}`),
  ]);
  setStatus(s); setStats(st); setLog(l);
}
const post = (path, body) => async () => { await api('adblock/' + path, body); await load(); };

async function applyDraft(op, path, value, done) {
  const clean = draft.v === snap.v.source;
  const result = await api('draft', { source: draft.v, op, path, value });
  setDraft(result.source);
  if (!clean) { toast(done + T(' — в черновике; черновик уже был изменён, примените его в разделе «Конфиг»')); return; }
  await preview();
  const applied = await apply();
  toast(T`${done} · применено (${applied.closed} закрыто) · сохраните в файл в разделе «Конфиг»`);
}

function Chart(props) {
  const max = () => Math.max(1, ...props.series.map(s => s[1]));
  const w = () => 720 / Math.max(1, props.series.length);
  const rect = (i, v, cls) => { const h = Math.round(v / max() * 104); return <rect class={cls} x={(i * w()).toFixed(1)} y={110 - h} width={Math.max(1, w() - 4).toFixed(1)} height={h}><title>{num(v)}</title></rect>; };
  return <svg class="ab-chart" viewBox="0 0 720 112" preserveAspectRatio="none" role="img" aria-label={T('Запросы и блокировки')}><For each={props.series}>{(s, i) => rect(i(), s[1], 'all')}</For><For each={props.series}>{(s, i) => rect(i(), s[2], 'blk')}</For></svg>;
}
const Bar = props => { const p = () => props.whole ? Math.min(1, props.part / props.whole) : 0; return <span class="meter" title={Math.round(p() * 100) + '%'}><b style={{ width: p() * 100 + '%' }} /></span>; };
const Table = props => <Show when={props.rows.length} fallback={<p class="empty pad">{props.empty}</p>}><table aria-label={props.label}>{props.head}<tbody><For each={props.rows}>{props.children}</For></tbody></table></Show>;

function Stats() {
  const s = () => stats(), st = () => status();
  const pct = () => s().total ? (s().blocked / s().total * 100).toFixed(1) + '%' : '—';
  const counts = () => new Map(s().lists.map(([name, n]) => [name, n]));
  return (
    <>
      <div class="stats four">
        <div class="stat"><div class="k">{T('DNS-запросов')}</div><div class="v">{num(s().total)}</div></div>
        <div class="stat"><div class="k">{T('Заблокировано')}</div><div class="v"><span class="bad">{num(s().blocked)}</span><small>{pct()}</small></div></div>
        <div class="stat"><div class="k">{T('Разрешено белым списком')}</div><div class="v">{num(s().allowed)}</div></div>
        <div class="stat"><div class="k">{T('Среднее время')}</div><div class="v">{s().total ? ms(s().micros / s().total) : '—'}</div><div class="s">{T('из кэша')} {s().total ? Math.round(s().cached / s().total * 100) : 0}%</div></div>
      </div>
      <div class="card">
        <header><h3>{s().bucket === 3600 ? T('Запросы по часам') : T('Запросы по дням')}</h3><span class="sp" />
          <span class="legend-keys"><span class="key all">■</span> {T('все')} <span class="key blk">■</span> {T('заблокированные')}</span>
          <div class="seg" role="group" id="ab-period" aria-label={T('Период')}><For each={PERIODS}>{([p, name]) => <button type="button" class={{ on: period() === p }} aria-pressed={String(period() === p)} onClick={() => { setPeriod(p); action(load); }}>{name}</button>}</For></div>
        </header>
        <div class="pad"><Chart series={s().series} /></div>
      </div>
      <div class="grid3">
        <div class="card"><header><h3>{T('Чаще блокируются')}</h3></header><Table label={T('Чаще блокируются')} rows={s().top_blocked} empty={T('Блокировок не было.')}>{([d, n]) => <tr><td class="mono ell" title={d}>{d}</td><td class="r">{num(n)}</td></tr>}</Table></div>
        <div class="card"><header><h3>{T('Чаще запрашиваются')}</h3></header><Table label={T('Чаще запрашиваются')} rows={s().top_queried} empty={T('Запросов не было.')}>{([d, n]) => <tr><td class="mono ell" title={d}>{d}</td><td class="r">{num(n)}</td></tr>}</Table></div>
        <div class="card"><header><h3>{T('Клиенты · доля блокировок')}</h3></header><Table label={T('Клиенты · доля блокировок')} rows={s().top_clients} empty={T('Клиентов не было.')}>{([c, n, b]) => <tr><td class="ell" title={c}>{c}</td><td class="r">{num(n)}</td><td><Bar part={b} whole={n} /></td></tr>}</Table></div>
      </div>
      <div class="grid2 even">
        <div class="card"><header><h3>{T('Срабатывания по спискам')}</h3></header>
          <Table label={T('Списки')} rows={st().lists} head={<thead><tr><th scope="col">{T('Список')}</th><th scope="col" class="r">{T('Правил')}</th><th scope="col" class="r">{T('Блокировок')}</th></tr></thead>}>{l => <tr><td>{listName(l.name)}</td><td class="r">{l.loaded ? num(l.rules) : '—'}</td><td class="r">{num(counts().get(l.name) || 0)}</td></tr>}</Table>
        </div>
        <div class="card"><header><h3>{T('Вышестоящие DNS-серверы')}</h3></header>
          <Table label={T('DNS-сервер')} rows={s().upstreams} empty={T('Запросов к вышестоящим серверам не было.')} head={<thead><tr><th scope="col">{T('DNS-сервер')}</th><th scope="col" class="r">{T('Запросов')}</th><th scope="col" class="r">{T('Среднее')}</th><th scope="col">Adblock</th></tr></thead>}>{([name, n, micros, skipped]) => (
            <tr><td>{name}</td><td class="r">{num(n)}</td><td class="r">{ms(micros / Math.max(1, n))}</td><td>{skipped >= n ? <span class="muted">{T('пропуск (skip_adblock)')}</span> : skipped ? <span class="warn">{T('частично (')}{num(skipped)} {T('без проверки)')}</span> : <span class="ok">{T('фильтруется')}</span>}</td></tr>
          )}</Table>
        </div>
      </div>
    </>
  );
}

function Log() {
  let typing;
  const set = patch => { setQuery({ ...query(), ...patch }); setLogPaused(false); action(load); };
  const blocked = e => e.result === 'blocked' || e.result === 'blocked_cname';
  const rule = e => e.result === 'blocked_cname' ? <>{e.target?.includes(':') || /^\d/.test(e.target || '') ? T('адрес') : 'CNAME'} → <code>{e.target}</code> · {listName(e.list)}</>
    : e.rule ? <><code>{e.rule}</code> · {listName(e.list)}</> : e.result === 'not_checked' ? <span class="muted">{T('не проверялся')}{e.upstream ? ' (' + e.upstream + ')' : ''}</span> : '';
  const badge = e => blocked(e) ? <span class="tag bad">{RESULTS[e.result]}</span> : e.result === 'allowed' ? <span class="tag ok">{T('белый список')}</span> : e.result === 'rewritten' ? <span class="tag">{T('переписан')}</span> : e.result === 'answered' || e.result === 'not_checked' ? <span class="ok">{T('ответ')}</span> : <span class="bad">{RESULTS[e.result] || e.result}</span>;
  const add = (name, allow) => action(() => applyDraft('append', 'adblock.rules', quote((allow ? '@@||' : '||') + name + '^'), allow ? T('Исключение @@||') + name + T('^ добавлено') : T('Правило ||') + name + T('^ добавлено')));
  return (
    <>
      <div class="bar">
        <label class="search"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5" /><path d="M16 16l4 4" /></svg>
          <input id="ab-search" type="search" aria-label={T('Поиск')} placeholder={T('Домен, клиент, правило')} value={query().search} onInput={e => { const v = e.currentTarget.value; clearTimeout(typing); typing = setTimeout(() => set({ search: v }), 300); }} />
        </label>
        <select id="ab-result" aria-label={T('Результат')} value={query().result} onChange={e => set({ result: e.currentTarget.value })}>
          <option value="all">{T('Все результаты')}</option><option value="blocked">{T('Заблокированные')}</option><option value="allowed">{T('Белый список')}</option><option value="rewritten">{T('Переписанные ($dnsrewrite)')}</option><option value="not_checked">{T('Не проверялись')}</option>
        </select>
        <select id="ab-client" aria-label={T('Клиент')} value={query().client} onChange={e => set({ client: e.currentTarget.value })}>
          <option value="">{T('Все клиенты')}</option><For each={log()?.clients || []}>{c => <option selected={c === query().client}>{c}</option>}</For>
        </select>
        <button type="button" id="ab-log-pause" class="ghost" aria-pressed={String(logPaused())} onClick={() => setLogPaused(!logPaused())}>{logPaused() ? '▶ ' + T('Продолжить') : '❚❚ ' + T('Пауза')}</button>
      </div>
      <div class="card scroll">
        <table aria-label={T('Журнал запросов')}>
          <thead><tr><th scope="col">{T('Время')}</th><th scope="col">{T('Клиент')}</th><th scope="col">{T('Запрос')}</th><th scope="col">{T('Результат')}</th><th scope="col">{T('Правило · список')}</th><th scope="col">{T('DNS-сервер · время')}</th><th /></tr></thead>
          <tbody id="ab-rows">
            <For each={log()?.entries || []} fallback={<tr><td colspan="7" class="empty">{T('Запросов по этому фильтру нет.')}</td></tr>}>{e => (
              <tr>
                <td>{new Date(e.time).toLocaleTimeString(LANG)}</td>
                <td>{e.client}<Show when={e.who}><span class="sub">{e.who}</span></Show></td>
                <td>{e.name} <span class="tag">{e.qtype}</span></td>
                <td>{badge(e)}</td>
                <td class="wrap">{rule(e)}</td>
                <td class="muted">{e.upstream || '—'} · {e.cached ? T('кэш') : ms(e.micros)}</td>
                <td class="r"><Show when={e.result !== 'not_checked'}><button type="button" class="small" onClick={() => add(e.name, blocked(e))}>{blocked(e) ? T('Разблокировать') : T('Заблокировать')}</button></Show></td>
              </tr>
            )}</For>
          </tbody>
        </table>
      </div>
      <p class="muted small">{T('Журнал — последние')} {num(status().log_size)} {T('запросов в памяти')}{status().log_file ? T(', копия в ') + status().log_file : ''}. {T('«Разблокировать» и «Заблокировать» добавляют правило в «Свои правила» через черновик конфига.')}</p>
    </>
  );
}

// The list's entry with `enabled` set, written whole: a list given as a bare URL has no block to add it to.
function listEntry(l, enabled) {
  const s = l.source;
  const lines = s.url ? ['url: ' + quote(s.url), ...(s.update !== 86400 ? ['update: ' + s.update] : []), ...(s.via ? ['via: ' + quote(s.via)] : [])] : ['path: ' + quote(s.path)];
  if (!enabled) lines.push('enabled: false');
  return lines.join('\n');
}
function ListRows(props) {
  const toggle = l => action(async () => {
    const path = (l.kind === 'allow' ? 'adblock.allow_lists.' : 'adblock.lists.') + l.name;
    try { await applyDraft('set', path, listEntry(l, !l.enabled), T`Список «${l.name}» ${l.enabled ? T('выключен') : T('включён')}`); } finally { await load(); }
  });
  const update = name => action(async () => { await api('adblock/update', { name }); toast(T('Обновление «') + name + T('» запущено')); });
  return (
    <Table label={props.label} rows={props.lists} empty={props.empty} head={<thead><tr><th /><th scope="col">{T('Имя')}</th><th scope="col">{T('Источник')}</th><th scope="col" class="r">{T('Правил')}</th><th scope="col">{T('Состояние')}</th><th /></tr></thead>}>{l => (
      <tr class={{ off: !l.enabled }}>
        <td><Show when={!l.name.includes('.')}><input type="checkbox" class="switch" checked={l.enabled} aria-label={T('Список') + ' ' + l.name + ' ' + T('включён')} onChange={e => { e.currentTarget.blur(); toggle(l); }} /></Show></td>
        <td>{l.name}</td>
        <td class="muted wrap">{l.source.url ? `URL · ${every(l.source.update)}${l.source.via ? T(' · через ') + l.source.via : ''}` : l.source.path}</td>
        <td class="r">{l.loaded ? num(l.rules) : '—'}</td>
        <td class="wrap">{l.error ? <span class="bad">{l.error}</span> : !l.loaded ? <span class="muted">{T('загружается…')}</span> : l.warnings[0] ? <span class="warn">{T('строка')} {l.warnings[0].line}: {l.warnings[0].text}{l.skipped > 1 ? T` (пропущено ${num(l.skipped)})` : ''}</span> : <span class="muted">{T('обновлён')} {ago(l.updated)}</span>}</td>
        <td class="r"><button type="button" class="small" data-update={l.name} onClick={() => update(l.name)}>{T('Обновить')}</button></td>
      </tr>
    )}</Table>
  );
}
function Lists() {
  const st = () => status();
  const own = () => st().lists.find(l => l.kind === 'rules');
  const [checked, setChecked] = createSignal(null);
  let domain;
  const check = e => { e.preventDefault(); action(async () => setChecked(await api('adblock/check', { domain: domain.value }))); };
  return (
    <>
      <div class="card">
        <header><h3>{T('Чёрные списки')}</h3><span class="sp" />
          <button type="button" id="ab-update" onClick={() => action(async () => { const r = await api('adblock/update', {}); toast(T('Обновление запущено: ') + r.started + T(' спис.')); })}>{T('Обновить все')}</button>
          <button type="button" class="primary" onClick={() => openConfig(true)}>{T('Изменить в конфиге')}</button>
        </header>
        <ListRows label={T('Списки')} lists={st().lists.filter(l => l.kind === 'block')} empty={T('Списков нет.')} />
      </div>
      <div class="grid2 even">
        <div class="card"><header><h3>{T('Белые списки')}</h3></header><ListRows label={T('Белые списки')} lists={st().lists.filter(l => l.kind === 'allow')} empty={T('Белых списков нет.')} /></div>
        <div class="card">
          <header><h3>{T('Свои правила')}</h3><span class="sp" /><span class="hint" tabindex="0" title={T('Синтаксис AdGuard DNS: ||домен^, @@ — исключение, $important, $client, $dnstype, $dnsrewrite, $badfilter, /regex/.')}>?</span></header>
          <div class="pad">
            <pre class="ab-rules">{own()?.source?.length ? own().source.join('\n') : T('! правил нет')}</pre>
            <For each={own()?.warnings || []}>{w => <p class="warn">{T`правило ${w.line}: ${w.text}`}</p>}</For>
            <form id="ab-check" class="inline" onSubmit={check}>
              <input id="ab-domain" ref={el => domain = el} placeholder="ads.example.com" aria-label={T('Проверить домен')} required />
              <button type="submit">{T('Проверить')}</button>
            </form>
            <Show when={checked()}>{r => <p id="ab-checked" aria-live="polite">{r().domain}: <b>{RESULTS[r().result]}</b>{r().rule ? <> · <code>{r().rule}</code> · {listName(r().list)}</> : ''}</p>}</Show>
          </div>
        </div>
      </div>
    </>
  );
}

function Clients() {
  const name = () => PERIODS.find(([p]) => p === period())[1];
  return (
    <div class="grid2 even">
      <div class="card">
        <header><h3>{T('Настроенные клиенты')}</h3><span class="sp" /><span class="hint" tabindex="0" title={T('Клиент выбирается по источнику (адрес или сеть), inbound\'у и пользователю; первый подходящий.')}>?</span><button type="button" class="primary" onClick={() => openConfig(true)}>{T('Изменить в конфиге')}</button></header>
        <Table label={T('Клиенты')} rows={status().clients} empty={T('Клиентов не задано: ко всем применяются все списки.')} head={<thead><tr><th scope="col">{T('Имя')}</th><th scope="col">{T('Кто')}</th><th scope="col">{T('Списки')}</th></tr></thead>}>{c => (
          <tr><td>{c.name}</td><td>{[...c.source, ...c.inbound.map(i => 'inbound ' + i), ...c.user.map(u => 'user ' + u)].join(', ')}</td><td>{c.enabled ? (c.lists ? c.lists.join(', ') : T('все списки')) : <span class="warn">{T('фильтрация выключена')}</span>}</td></tr>
        )}</Table>
      </div>
      <div class="card">
        <header><h3>{T('Активные клиенты ·')} {name()}</h3></header>
        <Table label={T('Клиенты')} rows={stats().top_clients} empty={T('Запросов не было.')}>{([c, n, b]) => <tr><td class="ell" title={c}>{c}</td><td class="r">{num(n)}</td><td class="r bad">{num(b)}</td><td><Bar part={b} whole={n} /></td></tr>}</Table>
      </div>
    </div>
  );
}

function Settings() {
  const st = () => status();
  const resp = () => typeof st().block_response === 'string' ? { null_ip: T('0.0.0.0 и ::'), nxdomain: 'NXDOMAIN', refused: 'REFUSED' }[st().block_response] : st().block_response.ip.join(', ');
  const yes = v => v ? T('включено') : T('выключено');
  const persist = () => action(() => applyDraft('set', 'adblock.enabled', st().enabled ? 'false' : 'true', st().enabled ? T('Adblock выключен в конфиге') : T('Adblock включён в конфиге')));
  return (
    <div class="grid2 even">
      <div class="card">
        <header><h3>{T('Управление')}</h3></header>
        <div class="pad stack">
          <div class="inline">
            <Show when={st().stopped} fallback={<button type="button" id="ab-stop" onClick={() => action(post('stop', { stopped: true }))}>{T('Остановить до перезапуска')}</button>}><button type="button" id="ab-start" onClick={() => action(post('stop', { stopped: false }))}>{T('Запустить')}</button></Show>
            <button type="button" id="ab-persist" onClick={persist}>{st().enabled ? T('Выключить в конфиге') : T('Включить в конфиге')}</button>
            <button type="button" id="ab-clear" class="ghost danger" onClick={() => { if (confirm(T('Очистить статистику и журнал?'))) action(post('clear_stats', {})); }}>{T('Очистить статистику')}</button>
          </div>
          <p class="muted small">{T('Пауза и остановка действуют сразу и не трогают DNS, кэш и соединения; остановка держится до перезапуска процесса. «В конфиге» меняет adblock.enabled в черновике и применяет его.')}</p>
        </div>
      </div>
      <div class="card">
        <header><h3>{T('Текущие настройки')}</h3></header>
        <table class="kv" aria-label={T('Настройки')}><tbody>
          <tr><th scope="row">{T('Ответ на блокировку')}</th><td>{resp()} · TTL {st().blocked_ttl}{T(' с')}</td></tr>
          <tr><th scope="row">{T('Проверка ответов (CNAME и IP)')}</th><td>{yes(st().check_answers)}</td></tr>
          <tr><th scope="row">{T('Блокировать соединения по sniff-домену')}</th><td>{yes(st().enforce_on_route)}</td></tr>
          <tr><th scope="row">{T('Хранение статистики')}</th><td>{Math.round(st().retention / 86400 * 10) / 10}{T(' дн')}</td></tr>
          <tr><th scope="row">{T('Каталог данных')}</th><td class="wrap">{st().stats_path || T('не задан')}</td></tr>
          <tr><th scope="row">{T('Журнал запросов')}</th><td class="wrap">{num(st().log_size)}{T(' записей')}{st().log_file ? ' · ' + st().log_file : ''}</td></tr>
          <tr><th scope="row">{T('Анонимизация клиентов')}</th><td>{yes(st().anonymize_client)}</td></tr>
        </tbody></table>
      </div>
    </div>
  );
}

function Top() {
  const s = () => status();
  return (
    <Show when={s()?.configured}>
      <span class={['status', s().active ? 'ok' : s().stopped || s().paused_until ? 'warn' : 'bad']}>
        {s().active ? T('фильтрует') : s().paused_until ? T('на паузе до') + ' ' + new Date(s().paused_until * 1000).toLocaleTimeString(LANG) : s().stopped ? T('остановлен до перезапуска') : T('выключен в конфиге')}
      </span>
      <span class="muted small hide-narrow">{counted(s().lists.filter(l => l.kind !== 'rules').length, T('список'), T('списка'), T('списков'))} · {counted(s().rules, T('правило'), T('правила'), T('правил'))} · {s().bytes < 1048576 ? Math.ceil(s().bytes / 1024) + T(' КиБ') : (s().bytes / 1048576).toFixed(1) + T(' МиБ')}</span>
      <span class="sp" />
      <Show when={s().paused_until} fallback={<><button type="button" id="ab-pause" onClick={() => action(post('pause', { minutes: 10 }))}>{T('Пауза 10 мин')}</button><button type="button" id="ab-pause-60" onClick={() => action(post('pause', { minutes: 60 }))}>{T('1 ч')}</button></>}>
        <button type="button" id="ab-resume" class="primary" onClick={() => action(post('pause', { minutes: 0 }))}>{T('Возобновить')}</button>
      </Show>
    </Show>
  );
}

function subKeys(e) {
  const keys = VIEWS.map(([key]) => key), i = keys.indexOf(sub());
  const next = e.key === 'Home' ? 0 : e.key === 'End' ? keys.length - 1 : e.key === 'ArrowLeft' ? (i + keys.length - 1) % keys.length : e.key === 'ArrowRight' ? (i + 1) % keys.length : -1;
  if (next < 0) return;
  e.preventDefault();
  setSub(keys[next]);
  document.getElementById('ab-tab-' + keys[next])?.focus();
}

export function Adblock() {
  createEffect(() => view.get(), v => { if (v === 'adblock') action(load); });
  onSettled(() => {
    const id = setInterval(() => { if (view.v === 'adblock' && !paused.v && !busy.v && document.visibilityState === 'visible') load().catch(() => {}); }, 5000);
    return () => clearInterval(id);
  });
  return (
    <Page name="adblock" top={<Top />}>
      <Show when={status()} fallback={<p class="muted">{T('Загрузка…')}</p>}>
        <Show when={status().configured} fallback={<p class="card pad muted">{T('Секция adblock не задана: модуль ничего не делает.')}</p>}>
          <div class="subtabs" role="tablist" aria-label="Adblock" onKeyDown={subKeys}>
            <For each={VIEWS}>{([key, name]) => <button type="button" role="tab" id={'ab-tab-' + key} data-ab={key} aria-controls="ab-panel" aria-selected={String(sub() === key)} tabindex={sub() === key ? 0 : -1} onClick={() => setSub(key)}>{name}</button>}</For>
          </div>
          <div id="ab-panel" class="stack" role="tabpanel" aria-labelledby={'ab-tab-' + sub()}>
            <Show when={stats() && log()}>
              {sub() === 'stats' ? <Stats /> : sub() === 'log' ? <Log /> : sub() === 'lists' ? <Lists /> : sub() === 'clients' ? <Clients /> : <Settings />}
            </Show>
          </div>
        </Show>
      </Show>
    </Page>
  );
}
