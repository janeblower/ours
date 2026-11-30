'use strict';
// The Adblock section: shown when the running configuration has the module's API.
titles.adblock = ['Adblock', 'Фильтрация DNS по спискам AdGuard / hosts'];
const ab = {view: 'stats', period: 86400, status: null, stats: null, log: null, logPaused: false, timer: null};
const abNum = n => Number(n || 0).toLocaleString('ru-RU');
const abMs = micros => micros < 1000 ? '<1 мс' : abNum(Math.round(micros / 1000)) + ' мс';
const abQuote = text => "'" + String(text).replace(/'/g, "''") + "'";
const abNames = {answered: 'ответ', blocked: 'заблокирован', blocked_cname: 'заблокирован по CNAME', allowed: 'белый список', rewritten: 'переписан', not_checked: 'не проверялся', failed: 'ошибка'};
const abKinds = {block: 'Чёрный список', allow: 'Белый список', rules: 'Свои правила'};
function abListName(name) { return name === 'rules' ? 'Свои правила' : name; }
function abAgo(seconds) {
  if (!seconds) return '—';
  const d = Date.now() / 1000 - seconds;
  if (d < 90) return 'только что';
  if (d < 5400) return Math.round(d / 60) + ' мин назад';
  if (d < 129600) return Math.round(d / 3600) + ' ч назад';
  return Math.round(d / 86400) + ' дн назад';
}
function abEvery(seconds) { return seconds % 86400 === 0 ? 'каждые ' + seconds / 86400 + ' дн' : seconds % 3600 === 0 ? 'каждые ' + seconds / 3600 + ' ч' : 'каждые ' + Math.round(seconds / 60) + ' мин'; }

async function abLoad() {
  if (!state?.modules?.includes('adblock')) return;
  const [status, stats, log] = await Promise.all([
    api('adblock/status'),
    api('adblock/stats?period=' + ab.period),
    ab.logPaused && ab.log ? ab.log : api('adblock/log?limit=500&search=' + encodeURIComponent($('ab-search')?.value || '') + '&result=' + ($('ab-result')?.value || 'all') + '&client=' + encodeURIComponent($('ab-client')?.value || '')),
  ]);
  Object.assign(ab, {status, stats, log});
  abRender();
}
function abShow() {
  const on = !!state?.modules?.includes('adblock');
  document.querySelector('[data-tab="adblock"]').hidden = !on;
  if (!on && !$('adblock').hidden) tab('overview');
}
setInterval(abShow, 1000);
setInterval(() => { if (!$('adblock').hidden && !paused && !busy && document.visibilityState === 'visible') abLoad().catch(() => {}); }, 5000);
document.querySelector('[data-tab="adblock"]').addEventListener('click', () => action(abLoad));

function abHeader() {
  const s = ab.status;
  if (!s?.configured) return '<p class="note">Секция <code>adblock</code> не задана: модуль ничего не делает.</p>';
  const mark = s.active ? '<span class="ok">● включено</span>' : s.paused_until ? `<span class="warn">● приостановлено до ${new Date(s.paused_until * 1000).toLocaleTimeString('ru-RU')}</span>` : s.stopped ? '<span class="warn">● остановлено до перезапуска</span>' : '<span class="bad">● выключено в конфиге</span>';
  const lists = s.lists.filter(l => l.kind !== 'rules').length;
  const memory = s.bytes < 1048576 ? Math.ceil(s.bytes / 1024) + ' КиБ' : (s.bytes / 1048576).toFixed(1) + ' МиБ';
  return `<p class="note">${mark} · ${counted(lists, 'список', 'списка', 'списков')} · ${counted(s.rules, 'правило', 'правила', 'правил')} · ${memory} в памяти</p>`;
}
const abViews = [['stats', 'Статистика'], ['log', 'Журнал запросов'], ['lists', 'Списки и правила'], ['clients', 'Клиенты'], ['settings', 'Настройки']];
function abRender() {
  const root = $('adblock');
  if (root.contains(document.activeElement) && document.activeElement.matches('input,select')) {
    if (ab.view === 'log') $('ab-rows').innerHTML = abLogRows();
    return;
  }
  const tabs = `<div class="ab-tabs" role="tablist">${abViews.map(([key, name]) => `<button role="tab" data-ab="${key}" aria-selected="${ab.view === key}">${name}</button>`).join('')}</div>`;
  const body = !ab.status?.configured ? '' : {stats: abStats, log: abLog, lists: abLists, clients: abClients, settings: abSettings}[ab.view]();
  root.innerHTML = abHeader() + (ab.status?.configured ? tabs : '') + body;
  for (const b of root.querySelectorAll('[data-ab]')) b.onclick = () => { ab.view = b.dataset.ab; abRender(); };
  abBind();
}

function abChart(series) {
  const max = Math.max(1, ...series.map(s => s[1]));
  const w = 720 / Math.max(1, series.length), bar = Math.max(1, w - 4);
  const rect = (i, v, cls) => { const h = Math.round(v / max * 104); return `<rect class="${cls}" x="${(i * w).toFixed(1)}" y="${110 - h}" width="${bar.toFixed(1)}" height="${h}"><title>${abNum(v)}</title></rect>`; };
  return `<svg class="ab-chart" viewBox="0 0 720 112" preserveAspectRatio="none" role="img" aria-label="Запросы и блокировки">${series.map((s, i) => rect(i, s[1], 'all')).join('')}${series.map((s, i) => rect(i, s[2], 'blk')).join('')}</svg>`;
}
function abBar(part, whole) { const p = whole ? Math.min(1, part / whole) : 0; return `<svg class="ab-bar" viewBox="0 0 60 8" width="60" height="8"><rect width="60" height="8" rx="4"/><rect class="on" width="${(60 * p).toFixed(1)}" height="8" rx="4"/><title>${Math.round(p * 100)}%</title></svg>`; }
function abTable(rows, empty) { return rows.length ? `<table>${rows.join('')}</table>` : `<p class="note">${empty}</p>`; }

function abStats() {
  const s = ab.stats, st = ab.status;
  const pct = s.total ? (s.blocked / s.total * 100).toFixed(1) + '%' : '—';
  const pause = st.paused_until ? '<button id="ab-resume">Возобновить</button>' : '<button id="ab-pause">Приостановить на 10 мин</button>';
  const counts = new Map(s.lists.map(([name, n]) => [name, n]));
  const lists = st.lists.map(l => `<tr><td>${esc(abListName(l.name))}</td><td class="r">${l.loaded ? abNum(l.rules) : '—'}</td><td class="r">${abNum(counts.get(l.name) || 0)}</td></tr>`);
  const ups = s.upstreams.map(([name, n, micros, skipped]) => `<tr><td>${esc(name)}</td><td class="r">${abNum(n)}</td><td class="r">${abMs(micros / Math.max(1, n))}</td><td>${skipped >= n ? '<span class="note">пропуск (skip_adblock)</span>' : skipped ? `<span class="warn">частично (${abNum(skipped)} без проверки)</span>` : '<span class="ok">фильтруется</span>'}</td></tr>`);
  return `<div class="toolbar"><select id="ab-period" aria-label="Период"><option value="86400">24 часа</option><option value="604800">7 дней</option><option value="2592000">30 дней</option></select><span class="spacer"></span>${pause}<button id="ab-clear">Очистить статистику</button></div>
<div class="facts"><div class="fact"><div class="value">${abNum(s.total)}</div><div class="label">DNS-запросов</div></div>
<div class="fact"><div class="value bad">${abNum(s.blocked)} <small>${pct}</small></div><div class="label">Заблокировано</div></div>
<div class="fact"><div class="value">${abNum(s.allowed)}</div><div class="label">Разрешено белым списком</div></div>
<div class="fact"><div class="value">${s.total ? abMs(s.micros / s.total) : '—'}</div><div class="label">Среднее время ответа · из кэша ${s.total ? Math.round(s.cached / s.total * 100) : 0}%</div></div></div>
<div class="panel"><h3>${s.bucket === 3600 ? 'Запросы по часам' : 'Запросы по дням'}</h3>${abChart(s.series)}<div class="note"><span class="ab-key all">■</span> все запросы <span class="ab-key blk">■</span> заблокированные</div></div>
<div class="ab-g3"><div class="panel"><h3>Чаще всего блокируются</h3>${abTable(s.top_blocked.map(([d, n]) => `<tr><td>${esc(d)}</td><td class="r">${abNum(n)}</td></tr>`), 'Блокировок не было.')}</div>
<div class="panel"><h3>Чаще всего запрашиваются</h3>${abTable(s.top_queried.map(([d, n]) => `<tr><td>${esc(d)}</td><td class="r">${abNum(n)}</td></tr>`), 'Запросов не было.')}</div>
<div class="panel"><h3>Клиенты · доля блокировок</h3>${abTable(s.top_clients.map(([c, n, b]) => `<tr><td>${esc(c)}</td><td class="r">${abNum(n)}</td><td>${abBar(b, n)}</td></tr>`), 'Клиентов не было.')}</div></div>
<div class="ab-g2"><div class="panel"><h3>Срабатывания по спискам</h3><table><tr><th>Список</th><th class="r">Правил</th><th class="r">Блокировок</th></tr>${lists.join('')}</table></div>
<div class="panel"><h3>Вышестоящие DNS-серверы</h3>${abTable(['<tr><th>DNS-сервер</th><th class="r">Запросов</th><th class="r">Среднее</th><th>Adblock</th></tr>', ...ups], 'Запросов к вышестоящим серверам не было.')}</div></div>
<p class="note">Топы считаются по суткам. Статистика пишется на диск не чаще раза в 10 минут${st.stats_path ? ' (' + esc(st.stats_path) + ')' : ' — путь не задан, хранится только в памяти'}.</p>`;
}

function abLogRows() {
  const entries = ab.log?.entries || [];
  if (!entries.length) return '<tr><td colspan="7" class="empty">Запросов по этому фильтру нет.</td></tr>';
  return entries.map(e => {
    const blocked = e.result === 'blocked' || e.result === 'blocked_cname';
    const badge = blocked ? `<span class="badge bad-b">${abNames[e.result]}</span>` : e.result === 'allowed' ? '<span class="badge ok-b">белый список</span>' : e.result === 'rewritten' ? '<span class="badge">переписан</span>' : e.result === 'answered' || e.result === 'not_checked' ? '<span class="ok">ответ</span>' : `<span class="bad">${abNames[e.result] || esc(e.result)}</span>`;
    const rule = e.result === 'blocked_cname' ? `${e.target?.includes(':') || /^\d/.test(e.target || '') ? 'адрес' : 'CNAME'} → <code>${esc(e.target)}</code> · ${esc(abListName(e.list))}` : e.rule ? `<code>${esc(e.rule)}</code> · ${esc(abListName(e.list))}` : e.result === 'not_checked' ? `<span class="note">не проверялся${e.upstream ? ' (' + esc(e.upstream) + ')' : ''}</span>` : '';
    const up = `${e.upstream ? esc(e.upstream) : '—'} · ${e.cached ? 'кэш' : abMs(e.micros)}`;
    const act = blocked ? `<button class="ab-act" data-unblock="${esc(e.name)}">Разблокировать</button>` : e.result === 'not_checked' ? '' : `<button class="ab-act" data-block="${esc(e.name)}">Заблокировать</button>`;
    return `<tr><td>${new Date(e.time).toLocaleTimeString('ru-RU')}</td><td>${esc(e.client)}${e.who ? `<span class="note">${esc(e.who)}</span>` : ''}</td><td>${esc(e.name)} <span class="badge">${esc(e.qtype)}</span></td><td>${badge}</td><td>${rule}</td><td class="note">${up}</td><td>${act}</td></tr>`;
  }).join('');
}
function abLog() {
  const clients = (ab.log?.clients || []).map(c => `<option${$('ab-client')?.value === c ? ' selected' : ''}>${esc(c)}</option>`).join('');
  return `<div class="toolbar"><label class="search">Поиск<input id="ab-search" type="search" placeholder="Домен, клиент, правило…" value="${esc($('ab-search')?.value || '')}"></label><label>Результат<select id="ab-result"><option value="all">Все</option><option value="blocked">Заблокированные</option><option value="allowed">Белый список</option><option value="rewritten">Переписанные ($dnsrewrite)</option><option value="not_checked">Не проверялись</option></select></label><label>Клиент<select id="ab-client"><option value="">Все клиенты</option>${clients}</select></label><button id="ab-log-pause" aria-pressed="${ab.logPaused}">${ab.logPaused ? 'Продолжить' : 'Пауза'}</button></div>
<div class="panel scroll"><table><thead><tr><th>Время</th><th>Клиент</th><th>Запрос</th><th>Результат</th><th>Правило · список</th><th>DNS-сервер · время</th><th></th></tr></thead><tbody id="ab-rows">${abLogRows()}</tbody></table></div>
<p class="note">«Разблокировать» и «Заблокировать» добавляют правило в «Свои правила» через черновик конфига — тот же путь, что и в разделе «Конфиг»; если черновик уже изменён, правило остаётся в нём до применения. Журнал — последние ${abNum(ab.status.log_size)} запросов в памяти${ab.status.log_file ? ', копия в ' + esc(ab.status.log_file) : ', на диск — только по настройке'}.</p>`;
}

// The list's entry with `enabled` set, written whole: a list given as a bare URL has no block to add it to.
function abListEntry(l, enabled) {
  const s = l.source;
  const lines = s.url ? ['url: ' + abQuote(s.url), ...(s.update !== 86400 ? ['update: ' + s.update] : []), ...(s.via ? ['via: ' + abQuote(s.via)] : [])] : ['path: ' + abQuote(s.path)];
  if (!enabled) lines.push('enabled: false');
  return lines.join('\n');
}
function abListRow(l) {
  const src = l.source.url ? `URL · ${abEvery(l.source.update)}${l.source.via ? ' · через ' + esc(l.source.via) : ''}` : esc(l.source.path);
  const warn = l.warnings[0] ? `<span class="warn">строка ${l.warnings[0].line}: ${esc(l.warnings[0].text)}${l.skipped > 1 ? ` (пропущено ${abNum(l.skipped)})` : ''}</span>` : '';
  const stateText = l.error ? `<span class="bad">${esc(l.error)}</span>` : !l.loaded ? '<span class="note">загружается…</span>' : warn || `<span class="note">обновлён ${abAgo(l.updated)}</span>`;
  const toggle = l.name.includes('.') ? '' : `<input type="checkbox" class="ab-toggle" data-toggle="${esc(l.name)}" data-kind="${l.kind}"${l.enabled ? ' checked' : ''} aria-label="Список ${esc(l.name)} включён">`;
  return `<tr${l.enabled ? '' : ' class="off"'}><td>${toggle}</td><td>${esc(l.name)}${l.enabled ? '' : ' <span class="note">выключен</span>'}</td><td class="note wrap">${src}</td><td class="r">${l.loaded ? abNum(l.rules) : '—'}</td><td class="wrap">${stateText}</td><td><button class="ab-act" data-update="${esc(l.name)}">Обновить</button></td></tr>`;
}
function abLists() {
  const st = ab.status, block = st.lists.filter(l => l.kind === 'block'), allow = st.lists.filter(l => l.kind === 'allow'), own = st.lists.find(l => l.kind === 'rules');
  const head = '<tr><th></th><th>Имя</th><th>Источник</th><th class="r">Правил</th><th>Состояние</th><th></th></tr>';
  const rules = own?.source || [];
  const ownWarn = own?.warnings?.length ? `<p class="warn">${own.warnings.map(w => `правило ${w.line}: ${esc(w.text)}`).join('<br>')}</p>` : '';
  return `<div class="ab-g2"><div class="panel"><div class="toolbar"><h3>Чёрные списки</h3><span class="spacer"></span><button id="ab-update">Обновить все</button><button id="ab-edit" class="primary">Изменить в конфиге</button></div>${abTable(block.length ? [head, ...block.map(abListRow)] : [], 'Списков нет.')}
<p class="note">Формат определяется сам: AdGuard/ABP, hosts, список доменов, .srs. Скачанные списки компилируются в компактное дерево${st.stats_path ? ' и кэшируются на диск: после перезапуска не нужно качать заново' : '; задайте <code>stats.path</code>, чтобы они кэшировались на диск'}.</p></div>
<div class="panel"><div class="toolbar"><h3>Белые списки</h3></div>${abTable(allow.length ? [head, ...allow.map(abListRow)] : [], 'Белых списков нет.')}
<h3>Свои правила</h3><pre class="ab-rules">${rules.length ? rules.map(esc).join('\n') : '! правил нет'}</pre>${ownWarn}<div class="toolbar"><span class="note">Синтаксис AdGuard DNS: <code>||домен^</code>, <code>@@</code> — исключение, <code>$important</code>, <code>$client</code>, <code>$dnstype</code>, <code>$dnsrewrite</code>, <code>$badfilter</code>, <code>/regex/</code>.</span></div>
<form id="ab-check" class="toolbar"><label class="search">Проверить домен<input id="ab-domain" placeholder="ads.example.com" required></label><button type="submit">Проверить</button><span id="ab-checked" class="note" aria-live="polite"></span></form></div></div>`;
}

function abClients() {
  const st = ab.status, seen = ab.stats.top_clients;
  const rows = st.clients.map(c => {
    const match = [...c.source, ...c.inbound.map(i => 'inbound ' + i), ...c.user.map(u => 'user ' + u)].map(esc).join(', ');
    return `<tr><td>${esc(c.name)}</td><td>${match}</td><td>${c.enabled ? (c.lists ? c.lists.map(esc).join(', ') : 'все списки') : '<span class="warn">фильтрация выключена</span>'}</td></tr>`;
  });
  return `<div class="ab-g2"><div class="panel"><div class="toolbar"><h3>Настроенные клиенты</h3><span class="spacer"></span><button id="ab-edit" class="primary">Изменить в конфиге</button></div>${abTable(rows.length ? ['<tr><th>Имя</th><th>Кто</th><th>Списки</th></tr>', ...rows] : [], 'Клиентов не задано: ко всем применяются все списки.')}
<p class="note">Клиент выбирается по источнику (адрес или сеть), inbound'у и пользователю; первый подходящий. Имя клиента можно указать в <code>$client='имя'</code>.</p></div>
<div class="panel"><h3>Активные клиенты · ${ab.period === 86400 ? '24 часа' : ab.period === 604800 ? '7 дней' : '30 дней'}</h3>${abTable(seen.map(([c, n, b]) => `<tr><td>${esc(c)}</td><td class="r">${abNum(n)}</td><td class="r bad">${abNum(b)}</td><td>${abBar(b, n)}</td></tr>`), 'Запросов не было.')}</div></div>`;
}

function abSettings() {
  const st = ab.status;
  const resp = typeof st.block_response === 'string' ? {null_ip: '0.0.0.0 и ::', nxdomain: 'NXDOMAIN', refused: 'REFUSED'}[st.block_response] : st.block_response.ip.join(', ');
  const row = (k, v) => `<tr><th>${k}</th><td class="wrap">${v}</td></tr>`;
  const run = st.stopped ? '<button id="ab-start">Запустить</button>' : '<button id="ab-stop">Остановить до перезапуска</button>';
  return `<div class="ab-g2"><div class="panel"><h3>Управление без изменения конфига</h3><div class="toolbar">${run}${st.paused_until ? '<button id="ab-resume">Возобновить</button>' : '<button id="ab-pause">Пауза 10 мин</button><button id="ab-pause-60">Пауза 1 ч</button>'}</div>
<p class="note">Пауза и остановка действуют сразу и не трогают DNS, кэш и соединения. Остановка держится до перезапуска процесса.</p>
<h3>В конфиге</h3><div class="toolbar"><button id="ab-persist">${st.enabled ? 'Выключить в конфиге' : 'Включить в конфиге'}</button><button id="ab-edit">Изменить в конфиге</button></div>
<p class="note">Меняет <code>adblock.enabled</code> в черновике и применяет его; секция целиком применяется на месте, без пересборки DNS. Сохранить в файл — в разделе «Конфиг».</p></div>
<div class="panel"><h3>Текущие настройки</h3><table>${row('Ответ на блокировку', esc(resp) + ' · TTL ' + st.blocked_ttl + ' с')}${row('Проверка ответов (CNAME и IP)', st.check_answers ? 'да' : 'нет')}${row('Блокировать соединения по sniff-домену', st.enforce_on_route ? 'да' : 'нет')}${row('Хранение статистики', Math.round(st.retention / 86400 * 10) / 10 + ' дн')}${row('Каталог данных', st.stats_path ? esc(st.stats_path) : 'не задан')}${row('Журнал запросов', abNum(st.log_size) + ' записей' + (st.log_file ? ' · ' + esc(st.log_file) : ''))}${row('Анонимизация клиентов', st.anonymize_client ? 'да' : 'нет')}</table></div></div>`;
}

async function abApplyDraft(op, path, value, done) {
  const clean = $('source').value === state.source;
  const result = await api('draft', {source: $('source').value, op, path, value});
  setDraft(result.source);
  if (!clean) { toast(done + ' — в черновике; черновик уже был изменён, примените его в разделе «Конфиг»'); return; }
  await preview();
  const applied = await api('apply', {source: previewSource});
  state.source = $('source').value; invalidate();
  toast(`${done} · применено (${applied.closed} закрыто) · сохраните в файл в разделе «Конфиг»`);
}
function abBind() {
  const on = (id, fn) => { const el = $(id); if (el) el.onclick = () => action(fn); };
  const post = (path, body) => async () => { await api('adblock/' + path, body); await abLoad(); };
  on('ab-pause', post('pause', {minutes: 10})); on('ab-pause-60', post('pause', {minutes: 60})); on('ab-resume', post('pause', {minutes: 0}));
  on('ab-stop', post('stop', {stopped: true})); on('ab-start', post('stop', {stopped: false}));
  on('ab-clear', async () => { if (!confirm('Очистить статистику и журнал?')) return; await post('clear_stats', {})(); });
  on('ab-update', async () => { const r = await api('adblock/update', {}); toast('Обновление запущено: ' + r.started + ' спис.'); });
  on('ab-persist', () => abApplyDraft('set', 'adblock.enabled', ab.status.enabled ? 'false' : 'true', ab.status.enabled ? 'Adblock выключен в конфиге' : 'Adblock включён в конфиге'));
  for (const b of document.querySelectorAll('#adblock #ab-edit')) b.onclick = () => { tab('config'); configView(true); };
  for (const b of document.querySelectorAll('#adblock [data-toggle]')) b.onchange = () => action(async () => {
    const l = ab.status.lists.find(x => x.name === b.dataset.toggle && x.kind === b.dataset.kind);
    const path = (l.kind === 'allow' ? 'adblock.allow_lists.' : 'adblock.lists.') + l.name;
    b.blur();
    try { await abApplyDraft('set', path, abListEntry(l, !l.enabled), `Список «${l.name}» ${l.enabled ? 'выключен' : 'включён'}`); } finally { await abLoad(); }
  });
  for (const b of document.querySelectorAll('#adblock [data-update]')) b.onclick = () => action(async () => { await api('adblock/update', {name: b.dataset.update}); toast('Обновление «' + b.dataset.update + '» запущено'); });
  for (const b of document.querySelectorAll('#adblock [data-block]')) b.onclick = () => action(() => abApplyDraft('append', 'adblock.rules', abQuote('||' + b.dataset.block + '^'), 'Правило ||' + b.dataset.block + '^ добавлено'));
  for (const b of document.querySelectorAll('#adblock [data-unblock]')) b.onclick = () => action(() => abApplyDraft('append', 'adblock.rules', abQuote('@@||' + b.dataset.unblock + '^'), 'Исключение @@||' + b.dataset.unblock + '^ добавлено'));
  if ($('ab-period')) { $('ab-period').value = String(ab.period); $('ab-period').onchange = e => { ab.period = Number(e.target.value); action(abLoad); }; }
  if ($('ab-result')) {
    $('ab-result').value = ab.result || 'all';
    const reload = () => { ab.result = $('ab-result').value; ab.logPaused = false; action(abLoad); };
    $('ab-result').onchange = reload; $('ab-client').onchange = reload;
    let typing; $('ab-search').oninput = () => { clearTimeout(typing); typing = setTimeout(reload, 300); };
    $('ab-log-pause').onclick = () => { ab.logPaused = !ab.logPaused; abRender(); };
  }
  if ($('ab-check')) $('ab-check').onsubmit = e => { e.preventDefault(); action(async () => {
    const r = await api('adblock/check', {domain: $('ab-domain').value});
    $('ab-checked').innerHTML = `${esc(r.domain)}: <b>${abNames[r.result]}</b>${r.rule ? ` · <code>${esc(r.rule)}</code> · ${esc(abListName(r.list))}` : ''}`;
  }); };
}
