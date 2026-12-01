'use strict';
const $ = id => document.getElementById(id);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const pluralRules = new Intl.PluralRules(LANG);
function counted(n, one, few, many) {
  const form = { one, few, many }[pluralRules.select(n)] || many;
  return `${n.toLocaleString(LANG)} ${form}`;
}
const themeModes = ['system', 'light', 'dark'];
let themeMode = 'system';
try { const saved = localStorage.getItem('dashboard-theme'); if (themeModes.includes(saved)) themeMode = saved; } catch {}
function applyTheme() {
  document.documentElement.dataset.theme = themeMode;
  const names = { system: T('Система (авто)'), light: T('Светлая'), dark: T('Тёмная') };
  $('theme-toggle').innerHTML = '◐ <span class="theme-name">' + names[themeMode] + '</span>';
  $('theme-toggle').setAttribute('aria-label', T('Тема: ') + names[themeMode] + T('. Переключить тему'));
  $('theme-toggle').title = T('Светлая → тёмная → система (авто)');
}
$('theme-toggle').onclick = () => { themeMode = themeModes[(themeModes.indexOf(themeMode) + 1) % themeModes.length]; try { localStorage.setItem('dashboard-theme', themeMode); } catch {} applyTheme(); };
applyTheme();
// A remembered token is tried only after a request without it was refused: with admin.users the
// browser signs the requests in itself, and a token would take the place of its credentials.
let token = new URLSearchParams(location.hash.slice(1)).get('token') || '';
if (location.hash) history.replaceState(null, '', location.pathname);
if (token) sessionStorage.setItem('admin-token', token);
addEventListener('hashchange',()=>{const incoming=new URLSearchParams(location.hash.slice(1)).get('token');if(incoming){token=incoming;sessionStorage.setItem('admin-token',token);history.replaceState(null,'',location.pathname);refresh();}});
let state, draftConfig, draftGraph, draftObjects, previewSource = null, previewRevision = null, paused = false, refreshing = false, busy = false, selectedId = null, object = null, graphSelected = null;
const priorCounters=new Map();let rateTime=performance.now(),lastSeen=null;
const titles = {overview:[T('Обзор'),T('Активная конфигурация и состояние маршрутов')],config:[T('Конфиг'),T('Зависимости, черновик и применение изменений')],connections:[T('Соединения'),T('Живые потоки и ограниченная история завершённых')],events:[T('События'),T('Ошибки, переключения и изменения конфигурации')],clients:[T('Клиенты'),T('Пиры WireGuard, ссылки и подписки для пользователей входов')]};
function toast(message, bad=false) { $('toast').textContent=message; $('toast').className=bad?'bad':''; $('toast').hidden=false; clearTimeout(toast.timer); toast.timer=setTimeout(()=>$('toast').hidden=true,5000); }
async function api(path, body, retried=false) {
  let response;const sent=token;
  try { response = await fetch('/api/v1/'+path,{method:body?'POST':'GET',credentials:'same-origin',headers:{...(sent?{Authorization:'Bearer '+sent}:{}),...(body?{'Content-Type':'application/json'}:{})},body:body?JSON.stringify({revision:state?.revision,...body}):undefined,signal:AbortSignal.timeout(14000)}); }
  catch { throw Error(T('Процесс ours не отвечает: он остановлен, перезапускается или перегружен.')); }
  let value; try { value=await response.json(); } catch { throw Error(T('Некорректный ответ Admin API')); }
  if(response.status===401&&/^Basic/i.test(response.headers.get('WWW-Authenticate')||'')){
    if(sent&&!retried){token='';sessionStorage.removeItem('admin-token');return api(path,body,true);}
    throw Error(T('Имя или пароль не подошли: обновите страницу и войдите заново как пользователь из admin.users.'));
  }
  if(response.status===401&&!sent&&!retried&&(token||sessionStorage.getItem('admin-token'))){token||=sessionStorage.getItem('admin-token');return api(path,body,true);}
  if(response.status===401){$('auth').hidden=false;throw Object.assign(Error(sent?T('Токен не подошёл: у каждого запуска процесса свой токен. Откройте ссылку из его вывода или введите токен этого запуска.'):T('Введите токен этого запуска.')),{signin:!sent});}
  if(!response.ok)throw apiError(value.error||`HTTP ${response.status}`);
  $('auth').hidden=true;document.querySelector('.app').classList.remove('signin');return value;
}
// The server's messages and codes, in the words of the page. A configuration error keeps its
// position, which links to the line in the editor.
const API_ERRORS=[[/^conflict: running configuration changed.*/,T('Активный конфиг изменился: обновите страницу перед применением.')],[/^destination without a port: (.*)/,T('В назначении нет порта: $1. Пример: example.org:443.')],[/^unknown group$/,T('Такой группы нет.')],[/^connection already closed$/,T('Соединение уже закрыто.')],[/^no previous configuration$/,T('Предыдущей версии конфига нет.')],[/^too many admin connections.*/,T('Слишком много одновременных запросов к Admin API; повторите.')],[/^admin queue busy.*/,T('Admin API занят; повторите.')],[/^admin stopped$/,T('Admin API остановлен.')],[/^configuration exceeds 2 MiB$/,T('Конфиг больше 2 МиБ.')],[/^cross-origin request denied$/,T('Запрос с другого сайта отклонён.')],[/^invalid Host$/,T('Адрес страницы не принят: откройте дашборд по 127.0.0.1 или localhost.')]];
function apiError(message){const at=/^(\d+):(\d+): ([^]*)$/.exec(message);if(at)return Object.assign(Error(T`Ошибка в конфиге, строка ${at[1]}, столбец ${at[2]}: ${at[3]}`),{line:+at[1],column:+at[2],detail:at[3]});
 for(const [pattern,text] of API_ERRORS)if(pattern.test(message))return Error(message.replace(pattern,text));
 return Error(/[а-яё]/i.test(message)?message:'Admin API: '+message);}
// An error with a position, as text with a link to that place in the editor.
function errorHtml(error){const line=Number(error.line)||0,column=Number(error.column)||0;return line?`${T('Ошибка в конфиге,')} <button type="button" class="link" data-line="${line}" data-column="${column}">${T('строка')} ${line}${T(', столбец')} ${column}</button>: ${esc(error.detail)}`:esc(error.message);}
const inView=e=>{const r=e.getBoundingClientRect();return r.bottom>0&&r.top<innerHeight;};
function failure(error){if(error.shown)return;$('notice').innerHTML=errorHtml(error);$('notice').hidden=false;if(!inView($('notice')))toast(error.message,true);}
async function action(fn){if(busy)return;busy=true;document.querySelector('main').setAttribute('aria-busy','true');try{$('notice').hidden=true;$('toast').hidden=true;await fn();}catch(e){failure(e);}finally{busy=false;document.querySelector('main').removeAttribute('aria-busy');refresh();}}
const tabs = document.querySelector('[role="tablist"]');
const narrowTabs = matchMedia('(max-width: 860px)');
function describeTabs() {
  tabs.setAttribute('aria-orientation', narrowTabs.matches ? 'horizontal' : 'vertical');
}
narrowTabs.addEventListener('change', describeTabs);
describeTabs();
function tab(name) {
  if (name !== 'config') maximizeGraph(false);
  for (const b of tabs.querySelectorAll('[data-tab]')) {
    const selected = b.dataset.tab === name;
    $(b.dataset.tab).hidden = !selected;
    b.setAttribute('aria-selected', selected);
    b.tabIndex = selected ? 0 : -1;
  }
  [$('page-title').textContent, $('page-note').textContent] = titles[name];
  if (name === 'config') drawEdges();
  if (name === 'connections') {
    if (state) renderConnections();
    drawTraceGraph();
  }
  if (name === 'clients') renderClients().catch(failure);
}
for (const b of tabs.querySelectorAll('[data-tab]')) b.onclick = () => tab(b.dataset.tab);
tabs.addEventListener('keydown', e => {
  const visible = [...tabs.querySelectorAll('[data-tab]:not([hidden])')];
  const index = visible.indexOf(e.target);
  if (index === -1) return;
  const [prev, next] = narrowTabs.matches ? ['ArrowLeft', 'ArrowRight'] : ['ArrowUp', 'ArrowDown'];
  let target;
  if (e.key === 'Home') target = visible[0];
  else if (e.key === 'End') target = visible.at(-1);
  else if (e.key === prev) target = visible[(index + visible.length - 1) % visible.length];
  else if (e.key === next) target = visible[(index + 1) % visible.length];
  else return;
  e.preventDefault();
  target.focus();
  if (target !== e.target) target.click();
});
$('login').onclick=()=>{token=$('token').value.trim();sessionStorage.setItem('admin-token',token);refresh();};$('token').onkeydown=e=>{if(e.key==='Enter')$('login').click();};
$('refresh').onclick=()=>refresh();$('update-subscriptions').onclick=()=>action(async()=>{const result=await api('subscriptions/update',{});toast(T('Обновление запущено: ')+result.started.join(', '));});$('pause').onclick=()=>{paused=!paused;$('pause').textContent=paused?T('Продолжить'):T('Пауза');$('pause').setAttribute('aria-pressed',paused);if(!paused)refresh();};
function bytes(n){if(n<1024)return Math.round(n)+' B';const units=['KiB','MiB','GiB'];let i=-1;do{n/=1024;i++;}while(n>=1024&&i<2);return n.toFixed(1)+' '+units[i];}
function invalidate(){previewSource=null;previewRevision=null;$('apply').disabled=true;markDirty();}
const draftDirty=()=>!!state&&$('source').value!==state.source;
// Line numbers of the editor; the textarea does not wrap, so each number stands by its line.
function numberLines(){const lines=$('source').value.split('\n').length,g=document.querySelector('#source-view .lines');if(g.dataset.count!==String(lines)){g.dataset.count=lines;g.textContent=Array.from({length:lines},(_,i)=>i+1).join('\n');}g.scrollTop=$('source').scrollTop;}
$('source').addEventListener('scroll',()=>{document.querySelector('#source-view .lines').scrollTop=$('source').scrollTop;});
// The cursor on a line and column of the draft, as an error names them.
function gotoSource(line,column){tab('config');configView(true);const t=$('source'),lines=t.value.split('\n'),at=lines.slice(0,line-1).reduce((n,l)=>n+l.length+1,0)+Math.min(column-1,(lines[line-1]||'').length);
 t.focus({preventScroll:true});t.setSelectionRange(at,at);const height=parseFloat(getComputedStyle(t).lineHeight)||18;t.scrollTop=Math.max(0,(line-1)*height-t.clientHeight/3);numberLines();t.scrollIntoView({block:'nearest'});}
document.addEventListener('click',e=>{const link=e.target.closest('[data-line]');if(link)gotoSource(+link.dataset.line,+link.dataset.column);});
function markDirty(){numberLines();const dirty=draftDirty();$('dirty').textContent=dirty?T('Есть изменения в черновике'):T('Черновик совпадает с активным');$('reset-draft').disabled=!dirty||!!state?.demo;$('undo-draft').disabled=!draftHistory.length||!!state?.demo;}
// Programmatic edits replace the textarea value, which the browser's own undo does not cover.
const draftHistory=[];
function setDraft(text){const before=$('source').value;if(text===before)return;draftHistory.push({before,after:text});if(draftHistory.length>20)draftHistory.shift();$('source').value=text;invalidate();}
async function syncDraft(){if(draftDirty()){await preview();return;}$('preview-result').hidden=true;draftConfig=state.config;draftGraph=state.graph;draftObjects=state.objects;renderGraph();}
$('undo-draft').onclick=()=>{const last=draftHistory.at(-1);if(!last)return;if($('source').value!==last.after&&!confirm(T('После последней правки черновик меняли вручную. Отмена вернёт текст до правки, ручные изменения пропадут. Продолжить?')))return;draftHistory.pop();$('source').value=last.before;invalidate();action(syncDraft);};
$('reset-draft').onclick=()=>{setDraft(state.source);toast(T('Черновик сброшен к активной версии; «Отменить правку» вернёт его'));action(syncDraft);};
addEventListener('beforeunload',e=>{if(draftDirty()&&!state.demo){e.preventDefault();e.returnValue='';}});
$('source').oninput=invalidate;
// The live parts every time; the configuration only when its revision moved.
async function snapshot(){
 const [status,live,groups,events,subscriptions]=await Promise.all(['status','connections','groups','events','subscriptions'].map(r=>api(r)));
 const config=state&&state.revision===status.revision?{revision:state.revision,source:state.source,config:state.view,objects:state.objects,graph:state.graph}:await api('config');
 return {...status,...live,groups,events,subscriptions,...config,view:config.config};
}
async function refresh(){if(refreshing||busy)return;refreshing=true;try{
 const wasOffline=$('live').classList.contains('off');const next=await snapshot();if(wasOffline)$('notice').hidden=true;const dirty=state&&$('source').value!==state.source;
 if(!state||(!dirty&&next.source!==state.source)){$('source').value=next.source;draftConfig=model(next.config);draftGraph=next.graph;draftObjects=next.objects;renderGraph();}
 if(state&&state.revision!==next.revision){previewSource=null;$('apply').disabled=true;if(dirty){$('notice').textContent=T('Активный конфиг изменился. Черновик сохранён; сравните его с новой версией перед применением.');$('notice').hidden=false;}}
 const now=performance.now(),dt=Math.max(.001,(now-rateTime)/1000);rateTime=now;for(const c of next.connections){const old=priorCounters.get(c.id);c.up_rate=old&&!c.closed?Math.max(0,c.up-old.up)/dt:0;c.down_rate=old&&!c.closed?Math.max(0,c.down-old.down)/dt:0;priorCounters.set(c.id,{up:c.up,down:c.down});}const ids=new Set(next.connections.map(c=>c.id));for(const id of priorCounters.keys())if(!ids.has(id))priorCounters.delete(id);
 next.config=model(next.config);state=next;$('source').readOnly=!!state.demo;$('demo-banner').hidden=!state.demo;for(const id of ['apply','save','rollback','preview'])if(state.demo)$(id).disabled=true;$('revision').textContent=T('Конфиг · ревизия ')+state.revision;lastSeen=new Date();document.querySelector('main').classList.remove('stale');$('preview').disabled=!!state.demo;$('live').className='on';$('live').textContent=paused?T('Обновления на паузе'):T('Подключён · ')+new Date().toLocaleTimeString();
 $('footer').textContent=T`Admin API · ${location.host} · ${state.total_live} активных · история ${state.connections.filter(c=>c.closed).length} / 256`;
 $('rollback').disabled=!!state.demo||!state.can_rollback;$('save').disabled=!state.can_save||state.saved;$('save-note').textContent=state.can_save?(state.saved?T('Активная версия сохранена в исходном файле.'):T('Активная версия отличается от файла. «Сохранить» запишет её атомарно с проверкой внешних изменений.')):T('Конфиг объединён из нескольких файлов или stdin: используйте «Скачать». Применение действует до перезапуска или reload с диска.');
 markDirty();renderOverview();renderConnections();renderEvents();updateGraphGroups();
 }catch(e){offline(e);}finally{refreshing=false;}}
// Whatever is on screen is from the last good answer; say so instead of keeping a green status.
function offline(e){if(e.signin){$('live').className='off';$('live').textContent=T('Нужен токен');$('notice').hidden=true;return;}const since=lastSeen?lastSeen.toLocaleTimeString():'';$('live').className='off';$('live').textContent=T('Нет соединения');$('notice').textContent=e.message+(since?T` Данные на странице — на ${since}.`:'');$('notice').hidden=false;
 $('health').className='status-line bad';$('health').textContent=since?T`● Нет связи с процессом с ${since}`:T('● Нет связи с процессом');document.querySelector('main').classList.toggle('stale',!!state);for(const id of ['apply','save','preview','rollback'])$(id).disabled=true;}
function renderOverview(){
 const cfg=state.config;
 const inbounds=cfg.inbounds||[],outbounds=cfg.outbounds||[],rules=cfg.route?.rules||[];
 const groups=outbounds.filter(o=>GROUP_TYPES.includes(o.type)).length;
 const counts=[[T('Активные соединения'),state.total_live],[T('Входы'),inbounds.length],[T('Выходы'),outbounds.length-groups],[T('Группы выходов'),groups],[T('Правила маршрутизации'),rules.length]];
 $('summary').innerHTML=counts.map(([label,value])=>`<div class="fact"><div class="label">${label}</div><div class="value">${value}</div></div>`).join('');
 const issues=state.graph.reduce((n,c)=>n+c.unresolved.length,0);$('health').className='status-line '+(issues||state.omitted?'warn':'ok');$('health').textContent=issues?T`Неразрешённых ссылок: ${issues}`:state.omitted?T`Диагностика заполнена: ${state.omitted} соединений пропущено; проксирование продолжается`:T('● Процесс доступен · конфигурация активна');
 const inbound=(cfg.inbounds||[]).map((v,i)=>v.tag||i).join(', ')||T('Не настроены'),outbound=cfg.route?.final||(cfg.outbounds?.[0]?.tag||'direct');
 $('pipeline').innerHTML=`<div class="stage"><span class="note">${T('Входящий трафик')}</span><b>${esc(inbound)}</b><span class="note">${counted(inbounds.length,T('точка входа'),T('точки входа'),T('точек входа'))}</span></div><div class="arrow">→</div><div class="stage"><span class="note">${T('Маршрутизация')}</span><b>${counted(rules.length,T('правило'),T('правила'),T('правил'))}</b></div><div class="arrow">→</div><div class="stage"><span class="note">${T('Маршрут по умолчанию')}</span><b>${esc(outbound)}</b><span class="note">${T('Точное решение — в трассировке соединения')}</span></div>`;
 const current=$('route-inbound').value;const options=(cfg.inbounds||[]).map((v,i)=>`<option value="${esc(v.tag||String(i))}">${esc(v.tag||String(i))}</option>`).join('');if($('route-inbound').innerHTML!==options){$('route-inbound').innerHTML=options;if([...$('route-inbound').options].some(o=>o.value===current))$('route-inbound').value=current;}
 renderSubscriptions();
 if($('groups').contains(document.activeElement))return;
 $('groups').innerHTML=state.groups.length?state.groups.map((g,i)=>`<div class="group-row"><b>${esc(g.tag)}</b><span class="badge">${esc(g.kind)}</span><span class="note">TCP → ${esc(g.tcp||T('недоступен'))} · UDP → ${esc(g.udp||T('недоступен'))}<br>${g.delays.map(d=>esc(d.tag)+': '+(d.ms===null?T('ошибка'):d.ms+T(' мс'))).join(' · ')}</span>${g.kind==='manual'?`<label>${T('Участник')} <select data-group="${i}" ${state.demo?'disabled':''}>${g.members.map(m=>`<option ${m===g.tcp?'selected':''}>${esc(m)}</option>`).join('')}</select></label>`:`<button data-probe="${i}" ${state.demo?'disabled':''}>${T('Проверить')}</button>`}</div>`).join(''):T('<div class="empty">Групп нет. Добавьте группу в конфиг.</div>');
 for(const b of $('groups').querySelectorAll('[data-probe]'))b.onclick=()=>action(async()=>{await api('probe',{group:state.groups[+b.dataset.probe].tag});toast(T('Проверка завершена'));});
 for(const select of $('groups').querySelectorAll('[data-group]'))select.onchange=()=>action(async()=>{await api('select',{group:state.groups[+select.dataset.group].tag,member:select.value});toast(T('Выбор группы изменён'));});
}
// Servers of a subscription are its outbounds `<name>/<server>`; a failed download keeps them.
function renderSubscriptions(){const subs=state.subscriptions||[];$('subscriptions-block').hidden=!subs.length;if(!subs.length||$('subscriptions').contains(document.activeElement))return;
 const when=s=>s.updated?new Date(s.updated*1000).toLocaleString():T('не загружалась');
 const traffic=u=>{if(!u)return'';const used=(u.upload||0)+(u.download||0);return`<br>${T('Трафик')} ${bytes(used)}${u.total?T(' из ')+bytes(u.total):''}${u.expire?T(' · до ')+new Date(u.expire*1000).toLocaleDateString():''}`;};
 const left=s=>[...s.skipped.map(x=>`<li>${esc(x.name)}: ${esc(x.reason)}</li>`),...s.dropped.map(x=>`<li>${esc(x.name)}: ${esc(x.reason)}</li>`)];
 $('subscriptions').innerHTML=subs.map((s,i)=>{const skipped=left(s);return`<div class="group-row"><b>${esc(s.name)}</b><span class="badge">${s.source==='file'?T('файл'):'URL'}</span><span class="note">${esc(s.location)} · ${s.servers.length} ${T('серверов')}${s.format?' · '+esc(s.format):''} · ${esc(when(s))}${s.error?`<br><span class="bad">${esc(s.error)}</span>`:''}${traffic(s.userinfo)}${skipped.length?`<details><summary>${T('Пропущено:')} ${skipped.length}</summary><ul>${skipped.join('')}</ul></details>`:''}</span><button data-subscription="${i}" ${state.demo?'disabled':''}>${T('Обновить')}</button></div>`;}).join('');
 for(const b of $('subscriptions').querySelectorAll('[data-subscription]'))b.onclick=()=>action(async()=>{await api('subscriptions/update',{name:subs[+b.dataset.subscription].name});toast(T('Обновление запущено'));});
}
function traceHtml(trace){return trace.length?`<ol class="trace">${trace.map(t=>`<li><span class="badge ${t.matched?'ok':''}">rule[${t.index}] · ${t.matched?T('совпало'):T('не совпало')}</span> <b>${esc(t.action)}</b><div>${esc(t.rule||T('Любое соединение'))}</div><span class="note">${esc(t.why)}</span></li>`).join('')}</ol>`:T('<p class="note">Правила не проверялись или трассировка недоступна.</p>');}
$('route-form').onsubmit=e=>{e.preventDefault();action(async()=>{const r=await api('route',{inbound:$('route-inbound').value,destination:$('destination').value,network:$('network').value,protocol:$('protocol').value});$('route-result').innerHTML=`<h3>${esc(r.destination)}: ${esc(decisionText(r))}</h3>${traceHtml(r.trace)}`;});};
function decisionText(r){switch(r.decision){case 'outbound':return T('выход ')+r.outbound;case 'default':return T('по умолчанию (route.final) → ')+r.outbound;case 'reject':return T('отклонить')+(REJECT_METHODS[r.method]?' '+REJECT_METHODS[r.method]:'');case 'hijack-dns':return T('перехват DNS');default:return r.decision;}}
const REJECT_METHODS={drop:T('без ответа'),reply:T('с ответом')};
// The API graph describes reload dependencies. This view lays configured objects out in
// three columns (inputs, rules, outputs) without changing that graph or the runtime router.
const graphView = { x: 0, y: 0, scale: 1, width: 0, height: 0, nodes: new Map(), rows: [], edges: [], el: new Map(), fitted: false, expanded: false, signature: '', open: new Set(), foldY: new Map() };
const list = value => value == null ? [] : Array.isArray(value) ? value : [value];
const graphNode = id => graphView.nodes.get(id);
const GROUP_TYPES = ['group'];
// A group a person chooses in: no rank, or `manual` with or without a default.
const isManual = c => !c.rank || c.rank === 'manual' || !!c.rank.manual;
const groupDefault = c => c.rank?.manual?.default || c.outbounds?.[0] || '';
const rankName = c => !c.rank ? 'manual' : typeof c.rank === 'string' ? c.rank : Object.keys(c.rank)[0];
const CONTINUING = { route: ['sniff', 'resolve', 'route-options'], dns: ['evaluate', 'route-options'] };
const TERMINAL_ACTIONS = ['reject', 'predefined', 'respond'];
const COL_W = 150, MIN_GAP = 28, LANE = 8, STACK_GAP = 22, FOLD_AT = 8, MEMBERS_SHOWN = 5;
// What the cards read of the configuration the modules decoded: an inbound, outbound or rule-set
// is the members of its own block under its name and type, with the outbound it dials through.
function model(view) {
  const entities = section => Object.entries(view?.[section] || {}).map(([tag, { type, dial, ...blocks }]) => ({ ...blocks[type], tag, type, ...(dial?.detour ? { detour: dial.detour } : {}) }));
  const sections = view?.sections || {}, rules = sections['route.rules'];
  return { inbounds: entities('inbounds'), outbounds: entities('outbounds'), dns: sections.dns,
    route: sections.route || rules ? { ...sections.route, rules: rules || [], rule_set: entities('rule_sets') } : undefined };
}
function outboundConfig(node) {
  if (node.kind !== 'outbound') return undefined;
  return (draftConfig?.outbounds || []).find((o, i) => (o.tag || String(i)) === node.tag);
}
const ruleActionFields = new Set(['action','outbound','server','server_name','method','no_drop','sniffer','timeout','override_destination','strategy','disable_cache','disable_optimistic_cache','rewrite_ttl','client_subnet','remove_client_subnet','rcode','answer','ns','extra','tag','race','speculative','fallback_delay','udp_timeout','udp_connect','udp_disable_domain_unmapping','tls_fragment','tls_fragment_fallback_delay','tls_record_fragment','tls_spoof','tls_spoof_method','override_address','override_port','network_strategy','network_type','fallback_network_type']);
function ruleFields(rule) {
  return Object.entries(rule).filter(([k,v]) => (!ruleActionFields.has(k) || (k==='network_type' && rule.action!=='route-options')) && !['type','mode','rules','invert'].includes(k) && v !== false && v != null && (!Array.isArray(v) || v.length));
}
function ruleCondition(rule) {
  if (rule.type === 'logical') {
    const children = (rule.rules || []).map(r => '(' + ruleCondition(r) + ')');
    return (rule.invert ? 'NOT ' : '') + (children.join(rule.mode === 'and' ? ' AND ' : ' OR ') || T('Любое'));
  }
  const summary = ruleFields(rule).map(([k,v]) => `${k}: ${list(v).map(x => typeof x === 'object' ? JSON.stringify(x) : x).join(', ')}`).join(' · ');
  return (rule.invert ? 'NOT ' : '') + (summary || T('Любое'));
}
function conditionHtml(rule) {
  if (rule.type === 'logical') return `${rule.invert ? 'NOT ' : ''}<span class="k">logical</span> ${esc((rule.mode || 'and').toUpperCase())} · ${(rule.rules || []).length} ${T('условий')}`;
  const fields = ruleFields(rule);
  if (!fields.length) return T('<span class="k">любое</span>');
  return (rule.invert ? 'NOT ' : '') + fields.map(([k,v]) => `<span class="k">${esc(k)}</span> ${esc(list(v).map(x => typeof x === 'object' ? JSON.stringify(x) : x).join(', '))}`).join(' <span class="k">·</span> ');
}
function dnsServerType(config) {
  return config?.type || (config?.address === 'fakeip' ? 'fakeip' : config?.address?.split('://')[0]) || 'dns';
}
function groupChoices(node) {
  const config = outboundConfig(node);
  if (!config || !GROUP_TYPES.includes(config.type)) return null;
  const live = state && draftConfig && $('source').value === state.source && state.groups.find(g => g.tag === node.tag);
  const selected = groupDefault(config), configured = isManual(config) && selected ? [selected] : [];
  const chosen = network => live ? live.chosen?.[network] || [live[network]].filter(Boolean) : configured;
  return { config, live, tcp: chosen('tcp'), udp: chosen('udp') };
}
// Whether a member takes connections now, and for which network when only for one.
function memberState(choice, tag) {
  const tcp = !!choice?.tcp.includes(tag), udp = !!choice?.udp.includes(tag);
  return { kind: tcp || udp ? 'sel' : 'cand', net: tcp === udp ? '' : tcp ? 'TCP' : 'UDP' };
}
// A large group shows its chosen members first and at most MEMBERS_SHOWN of them until opened.
function foldMembers(n) {
  const order = [...n.members.filter(m => m.kind === 'sel'), ...n.members.filter(m => m.kind !== 'sel')];
  const shown = new Set(n.members.length <= MEMBERS_SHOWN || graphView.open.has(n.tag) ? order : order.slice(0, MEMBERS_SHOWN));
  n.members.forEach(m => m.folded = !shown.has(m));
  return order.filter(m => shown.has(m));
}

function buildModel() {
  const cfg = draftConfig || {}, backend = new Map((draftGraph || []).map(n => [n.id, n]));
  const nodes = new Map(), rows = [], edges = [];
  const add = n => { const node = { dependencies: [], unresolved: [], ...backend.get(n.id), ...n }; nodes.set(n.id, node); return node; };
  for (const [i, c] of (cfg.inbounds || []).entries()) add({ id: `inbound[${c.tag || i}]`, kind: 'inbound', tag: c.tag || String(i), config: c, area: 'in' });
  for (const [i, c] of (cfg.route?.rule_set || []).entries()) add({ id: `rule-set[${c.tag || i}]`, kind: 'rule-set', tag: c.tag || String(i), config: c, area: 'sets' });
  for (const [i, c] of (cfg.outbounds || []).entries())
    add({ id: `outbound[${c.tag || i}]`, kind: 'outbound', tag: c.tag || String(i), config: c, area: 'exit', group: GROUP_TYPES.includes(c.type) });
  for (const [i, c] of (cfg.dns?.servers || []).entries()) add({ id: `dns-server[${c.tag || i}]`, kind: 'dns-server', tag: c.tag || String(i), config: c, section: 'dns', path: ['servers', i], area: 'dns' });
  const missing = (area, tag) => {
    const id = `${area === 'dns' ? 'missing-dns' : 'missing'}[${tag}]`;
    if (!nodes.has(id)) add({ id, kind: 'missing', tag, area });
    return id;
  };
  const outTarget = tag => nodes.has(`outbound[${tag}]`) ? `outbound[${tag}]` : missing('exit', tag);
  const dnsTarget = tag => nodes.has(`dns-server[${tag}]`) ? `dns-server[${tag}]` : missing('dns', tag);
  // One card per distinct action with its parameters: reject and reject·drop stay apart.
  const actions = new Map();
  const actionTarget = (section, rule, i) => {
    const params = Object.entries(rule).filter(([k]) => ruleActionFields.has(k) && k !== 'outbound' && k !== 'server');
    const key = section + JSON.stringify(params);
    if (!actions.has(key)) {
      const id = `${section}.action[${i}]`; actions.set(key, id);
      add({ id, kind: 'action', section, path: ['rules', i], rule, tag: rule.action, detail: rule.method || rule.rcode || '', area: section === 'dns' ? 'dns' : 'exit', users: [] });
    }
    const id = actions.get(key); nodes.get(id).users.push(i); return id;
  };
  const defaults = { route: cfg.route?.final || (cfg.outbounds?.[0] && (cfg.outbounds[0].tag || '0')), dns: cfg.dns?.final || (cfg.dns?.servers?.[0] && (cfg.dns.servers[0].tag || '0')) };
  for (const section of ['route', 'dns']) {
    if (!backend.has(section)) continue; // Do not manufacture implicit config sections.
    const config = cfg[section] || {}, target = section === 'dns' ? dnsTarget : outTarget;
    for (const [i, rule] of (config.rules || []).entries()) {
      const action = rule.action || 'route', id = `${section}.rules[${i}]`;
      let to = null, kind = section === 'dns' ? 'dns' : 'route';
      if (action === 'hijack-dns') { to = backend.has('dns') ? 'dns-entry' : null; kind = 'dns'; }
      else if (['route', 'bypass', 'evaluate'].includes(action)) to = target(section === 'dns' ? rule.server || defaults.dns : rule.outbound || defaults.route);
      else if (TERMINAL_ACTIONS.includes(action)) { to = actionTarget(section, rule, i); if (action === 'reject') kind = 'reject'; }
      const references = [];
      const collect = r => { references.push(...list(r.rule_set).map(tag => `rule-set[${tag}]`)); for (const child of r.rules || []) collect(child); };
      collect(rule);
      rows.push(add({ id, kind: 'rule', section, path: ['rules', i], index: i, rule, action, continuing: CONTINUING[section].includes(action), to, edgeKind: kind,
        dependencies: [...new Set([...references, ...(to && to !== 'dns-entry' ? [to] : [])])] }));
      if (to) edges.push({ from: id, to, kind });
    }
    const id = `${section}.final`, selected = defaults[section], to = selected ? target(selected) : null;
    rows.push(add({ id, kind: 'final', section, auto: !config.final, title: selected || (section === 'route' ? 'direct' : T('авто')), to, dependencies: to ? [to] : [] }));
    if (to) edges.push({ from: id, to, kind: 'final' });
  }
  const firstRoute = rows.find(r => r.section === 'route');
  for (const n of nodes.values()) if (n.kind === 'inbound') {
    const to = firstRoute ? firstRoute.id : defaults.route ? outTarget(defaults.route) : null;
    if (to) edges.push({ from: n.id, to, kind: 'input' });
  }
  // Group members: the live (or configured) choice is drawn, the rest stay chips. Layout
  // uses only the configured default, so a live selection moves links, never cards.
  for (const n of nodes.values()) if (n.group) {
    const choice = groupChoices(n), live = choice?.live, delays = new Map((live?.delays || []).map(d => [d.tag, d.ms]));
    const configured = isManual(n.config) ? groupDefault(n.config) : '';
    n.choice = choice;
    n.members = (n.config.outbounds || []).map(tag => ({ tag, to: outTarget(tag), weak: tag !== configured, ...memberState(choice, tag), ms: delays.get(tag) }));
    foldMembers(n);
  }
  const referenced = new Set(edges.map(e => e.to));
  for (const n of nodes.values()) for (const m of n.members || []) referenced.add(m.to);
  for (const n of nodes.values()) n.unused = n.area === 'exit' && n.kind !== 'action' && !referenced.has(n.id);
  // Large subscriptions: leaves no rule targets and no group selects fold into one card.
  const selected = new Set([...nodes.values()].flatMap(n => (n.members || []).filter(m => m.kind === 'sel').map(m => m.to)));
  const ruleTargets = new Set(edges.map(e => e.to));
  const quiet = [...nodes.values()].filter(n => n.area === 'exit' && !n.group && n.kind === 'outbound' && !ruleTargets.has(n.id) && !selected.has(n.id));
  graphView.folded = !graphView.expanded && quiet.length > FOLD_AT ? new Set(quiet.map(n => n.id)) : new Set();
  graphView.nodes = nodes; graphView.rows = rows; graphView.edges = edges;
}

function cardHtml(n) {
  const c = n.config || {}, attrs = `data-node="${esc(n.id)}" class="gcard`;
  const line = (title, type) => `<span class="gline"><b>${esc(title)}</b><span class="t">${esc(type)}</span></span>`;
  const chip = (text, ref, cls = 'dep', title = '') => `<span class="chip ${cls}"${ref ? ` data-ref="${esc(ref)}"` : ''}${title ? ` title="${esc(title)}"` : ''}>${esc(text)}</span>`;
  const invalid = n.unresolved?.length ? ' invalid' : '';
  if (n.kind === 'inbound') return `<button ${attrs} inbound${invalid}">${line(n.tag, c.type || '')}<span class="t">${esc(c.listen_port ? `${c.listen || '::'}:${c.listen_port}` : '')}${c.network ? ' · ' + esc(list(c.network).join(', ')) : ''}</span></button>`;
  if (n.kind === 'missing') return `<button ${attrs} missing invalid">${line(n.tag, T('не найден'))}</button>`;
  if (n.kind === 'action') return `<button ${attrs} action${n.tag === 'reject' ? ' reject' : ''}">${line(n.tag, n.detail)}<span class="t">${T('правила')} ${n.users.join(', ')}</span></button>`;
  if (n.kind === 'dns-server') {
    const type = dnsServerType(c), chips = [];
    if (c.detour) chips.push(chip('detour: ' + c.detour, `outbound[${c.detour}]`));
    if (c.domain_resolver) chips.push(chip('resolver: ' + (c.domain_resolver.server || c.domain_resolver), ''));
    if (type === 'fakeip') for (const i of graphView.nodes.values()) if (i.kind === 'inbound' && ['tproxy', 'tun', 'redirect'].includes(i.config?.type)) chips.push(chip(T`домен → route.rules (${i.tag})`, i.id, 'dep', T('FakeIP восстанавливает домен до route.rules')));
    const where = type === 'fakeip' ? [c.inet4_range, c.inet6_range].filter(Boolean).join(' · ') : c.server || c.address || '';
    return `<button ${attrs} dnss${invalid}">${line(n.tag, type + (where ? ' · ' + where : ''))}${chips.length ? `<span class="chips">${chips.join('')}</span>` : ''}</button>`;
  }
  if (n.group) {
    const shown = foldMembers(n), folded = n.members.filter(m => m.folded), open = graphView.open.has(n.tag);
    const chips = shown.map(m => chip(`${m.tag}${m.ms != null ? ' ' + m.ms + 'ms' : ''}${m.net ? ' · ' + m.net : ''}`, m.to, m.kind === 'sel' ? 'on' : '', m.kind === 'sel' ? T('выбран') : T('кандидат')));
    const pending = n.choice && !n.choice.tcp.length && !n.choice.udp.length ? T('<span class="t">выбор не определён</span>') : '';
    // A button may not hold a button: the toggle is laid over the space the card keeps for it.
    const fold = n.members.length > MEMBERS_SHOWN ? `<button type="button" class="gfold" data-fold="${esc(n.tag)}" aria-expanded="${open}" ${open ? `aria-label="${T('Свернуть участников группы')} ${esc(n.tag)}">${T('свернуть')}` : `aria-label="${T('Ещё')} ${folded.length} ${T('участников группы')} ${esc(n.tag)}" title="${esc(folded.map(m => m.tag).join(', '))}">${T('ещё')} ${folded.length}`}</button>` : '';
    return `<button ${attrs} group${fold ? ' folds' : ''}${n.unused ? ' unused' : ''}${invalid}">${line(n.tag, c.type)}${pending}<span class="chips">${chips.join('')}</span></button>${fold}`;
  }
  const where = c.server ? `${c.server}${c.server_port ? ':' + c.server_port : ''}` : '';
  const chips = [];
  if (n.subscription) chips.push(chip(T('подписка: ') + n.subscription, '', 'dep', T('Сервер подписки: состав меняется при обновлении')));
  if (c.detour) chips.push(chip('detour: ' + c.detour, `outbound[${c.detour}]`));
  const detour = chips.length ? `<span class="chips">${chips.join('')}</span>` : '';
  return `<button ${attrs} leaf${n.unused ? ' unused' : ''}${invalid}">${line(n.tag, c.type || n.kind)}${where ? `<span class="t">${esc(where)}</span>` : n.unused ? T('<span class="t">не используется</span>') : ''}${detour}</button>`;
}
function rowHtml(n) {
  const demo = !!state?.demo;
  if (n.kind === 'final') return `<button class="grow final${n.to ? '' : ' noport'}" data-node="${esc(n.id)}"><span class="gi">∗</span><span class="gc"><span class="k">final — ${n.section === 'dns' ? T('резолвер по умолчанию') : T('всё остальное')}</span></span><span class="pill">${esc(n.title)}${n.auto ? T(' · авто') : ''}</span></button>`;
  const pill = n.continuing && !n.to ? `<span class="pill cont">${esc(n.action)} ↓</span>`
    : n.action === 'hijack-dns' ? '<span class="pill dns">hijack-dns</span>'
    : n.edgeKind === 'reject' ? `<span class="pill rej">reject${n.rule.method ? ' · ' + esc(n.rule.method) : ''}</span>`
    : TERMINAL_ACTIONS.includes(n.action) ? `<span class="pill">${esc(n.action)}</span>`
    : `<span class="pill" title="${esc(graphNode(n.to)?.tag || '')}">${esc(graphNode(n.to)?.tag || '')}${n.continuing ? ' ↓' : ''}</span>`;
  const cls = ['grow', n.to ? '' : 'noport', n.action === 'hijack-dns' ? 'toleft' : '', graphNode(n.to)?.kind === 'missing' ? 'invalid' : ''].filter(Boolean).join(' ');
  return `<button class="${cls}" data-node="${esc(n.id)}" title="${esc(ruleCondition(n.rule))}"><span class="gi${demo ? '' : ' grip'}"${demo ? '' : ' title="' + T('Перетащите, чтобы изменить порядок') + '"'}>${n.index}</span><span class="gc">${conditionHtml(n.rule)}</span>${pill}</button>`;
}
function renderGraph(keepView = false) {
  if (!draftGraph) return;
  closeGraphPopover();
  buildModel();
  $('graph').innerHTML = '<div class="graph-world" id="graph-world"></div>';
  const world = $('graph-world'), nodes = [...graphView.nodes.values()];
  const of = area => nodes.filter(n => n.area === area && !graphView.folded.has(n.id));
  const rows = section => graphView.rows.filter(r => r.section === section);
  const block = (cls, title, note, body) => `<section class="gblock ${cls}"><header><b>${title}</b><span>${note}</span><span class="draft" hidden>${T('порядок изменён · черновик')}</span></header>${body}</section>`;
  const exit = of('exit'), dnsOut = of('dns'), inputs = of('in'), sets = of('sets');
  if (graphView.folded.size) exit.push({ id: 'exit.more', kind: 'more' });
  const parts = [];
  if (inputs.length || sets.length) parts.push(`<div class="gcol1">${inputs.length ? block('gb-in', T('Входы'), 'inbounds · ' + inputs.length, inputs.map(cardHtml).join('')) : ''}${sets.length ? block('gb-sets', 'Rule sets', sets.length + T(' · без связей'), `<div class="gsets">${sets.map(n => `<button class="gset" data-node="${esc(n.id)}">${esc(n.tag)}${n.config.type === 'remote' ? '<span class="rem" title="remote">↓</span>' : ''}</button>`).join('')}</div>`) : ''}</div>`);
  for (const section of ['route', 'dns']) {
    const r = rows(section); if (!r.length) continue;
    const count = counted(r.length - 1, T('правило'), T('правила'), T('правил'));
    const finalRow = r.at(-1);
    parts.push(block(`gb-${section}`, `${section}.rules`, `${count} · final → ${esc(finalRow.title)}`, `<div class="grows" data-section="${section}">${r.map(rowHtml).join('')}</div>${section === 'route' ? `<p class="ghint">${T('Сверху вниз, первое совпадение — выход. ↓ — действие не завершает обработку.')}${state?.demo ? '' : T(' Номер — перетащить.')} ${T('Клик — код правила.')}</p>` : ''}`));
  }
  if (exit.length) parts.push(block('gb-exit', T('Выходы'), T('содержащее — левее или выше содержимого'), `<div class="xarea">${exit.map(n => n.kind === 'more' ? `<button class="gcard leaf more" data-node="exit.more">${T('ещё')} ${counted(graphView.folded.size, T('выход'), T('выхода'), T('выходов'))}<span class="t">${T('не выбраны и без правил · показать')}</span></button>` : cardHtml(n)).join('')}</div>`));
  const dnsOrder = n => Math.min(...graphView.edges.filter(e => e.to === n.id).map(e => graphNode(e.from)?.index ?? 1e3), 1e3);
  if (dnsOut.length) parts.push(block('gb-dsrv', T('DNS-серверы'), 'dns.upstreams · ' + nodes.filter(n => n.kind === 'dns-server').length, dnsOut.sort((a, b) => (a.kind === 'action' ? -1 : 0) - (b.kind === 'action' ? -1 : 0) || dnsOrder(a) - dnsOrder(b)).map(cardHtml).join('')));
  world.innerHTML = `<span class="ghead gh-in">${T('Вход')}</span><span class="ghead gh-rules">${T('Правила')}</span><span class="ghead gh-exit">${T('Выход')}</span>${parts.join('')}<div id="gpop" class="gpop" hidden></div>`;
  if (!nodes.length) world.innerHTML = T('<p class="graph-empty">Нет настроенных компонентов. Откройте исходник, чтобы добавить конфигурацию.</p>');
  graphView.el = new Map([...world.querySelectorAll('[data-node]')].map(e => [e.dataset.node, e]));
  // Corridor between rules and outputs widens with the number of distinct targets.
  const targets = new Set(graphView.edges.filter(e => graphNode(e.to)?.area === 'exit').map(e => e.to));
  world.style.gridTemplateColumns = `220px 104px 380px ${Math.max(110, 40 + 10 * targets.size)}px auto`;
  graphView.fitted = keepView && graphView.fitted;
  graphView.signature = groupSignature();
  if (graphSelected && (graphNode(graphSelected) || draftGraph.some(n => n.id === graphSelected))) selectObject(graphSelected);
  else if (graphSelected) { graphSelected = null; object = null; $('object-editor').hidden = true; }
  transformGraph(); drawEdges();
}
function groupSignature() {
  return JSON.stringify([...graphView.nodes.values()].filter(n => n.group).map(n => n.members.map(m => [m.tag, m.kind, m.ms, m.net, m.folded])));
}
// Live group choices and delays change chips and edges, not the configuration.
function updateGraphGroups() {
  if (!$('graph-world') || !draftConfig) return;
  for (const n of graphView.nodes.values()) if (n.group) {
    const choice = groupChoices(n), delays = new Map((choice?.live?.delays || []).map(d => [d.tag, d.ms]));
    n.members = n.members.map(m => ({ ...m, ...memberState(choice, m.tag), ms: delays.get(m.tag) }));
    foldMembers(n);
  }
  if (groupSignature() !== graphView.signature) renderGraph(true);
}

// Geometry is measured from the DOM in world units (the world is CSS-scaled).
function rel(el) {
  const r = el.getBoundingClientRect(), w = $('graph-world').getBoundingClientRect(), s = graphView.scale;
  return { l: (r.left - w.left) / s, t: (r.top - w.top) / s, r: (r.right - w.left) / s, b: (r.bottom - w.top) / s, cy: ((r.top + r.bottom) / 2 - w.top) / s };
}
function segmentsOf(lines) {
  const segs = [];
  for (const L of lines) for (let i = 0; i < L.pts.length - 1; i++) segs.push({ bus: L.bus, a: L.pts[i], b: L.pts[i + 1] });
  return segs;
}
// Horizontal segments that pass over another bus's vertical segment get a line jump.
function crossings(segs) {
  const out = [];
  for (const h of segs) {
    if (h.a[1] !== h.b[1]) continue;
    const y = h.a[1], x1 = Math.min(h.a[0], h.b[0]), x2 = Math.max(h.a[0], h.b[0]);
    for (const v of segs) {
      if (v.bus === h.bus || v.a[0] !== v.b[0]) continue;
      const x = v.a[0], y1 = Math.min(v.a[1], v.b[1]), y2 = Math.max(v.a[1], v.b[1]);
      if (x > x1 + 8 && x < x2 - 8 && y > y1 + 1 && y < y2 - 1) out.push({ h, x });
    }
  }
  return out;
}
// One vertical corridor [xL, xR]: hops to the same target share a lane (bus); lane order
// minimises crossings, hidden candidate hops weighing least.
function corridor(hops, xL, xR) {
  const buses = new Map();
  for (const h of hops) { if (!buses.has(h.bus)) buses.set(h.bus, { bus: h.bus, ty: h.ty, hops: [] }); buses.get(h.bus).hops.push(h); }
  const B = [...buses.values()];
  const build = order => {
    const lanes = new Map(order.map((b, i) => [b.bus, order.length === 1 ? (xL + xR) / 2 : xL + i * (xR - xL) / (order.length - 1)]));
    return hops.map(h => {
      const lx = lanes.get(h.bus); h.lane = lx;
      h.pts = Math.abs(h.sy - h.ty) < 1 ? [[h.sx, h.sy], [h.tx, h.ty]] : [[h.sx, h.sy], [lx, h.sy], [lx, h.ty], [h.tx, h.ty]];
      return { bus: h.bus, kind: h.kind, pts: h.pts };
    });
  };
  const cost = order => { const l = build(order); return crossings(segmentsOf(l.filter(x => x.kind !== 'cand'))).length * 10 + crossings(segmentsOf(l)).length; };
  let best = null;
  for (const start of [[...B].sort((a, b) => a.ty - b.ty), [...B].sort((a, b) => b.ty - a.ty)]) {
    let order = start, c = cost(order), improved = true;
    while (improved) {
      improved = false;
      for (let i = 0; i < order.length - 1; i++) {
        const next = [...order]; [next[i], next[i + 1]] = [next[i + 1], next[i]];
        const nc = cost(next); if (nc < c) { order = next; c = nc; improved = true; }
      }
    }
    if (!best || c < best.c) best = { order, c };
  }
  build(best.order);
  const dots = [];
  for (const b of B) {
    const visible = b.hops.filter(h => h.kind !== 'cand' && Math.abs(h.sy - h.ty) >= 1);
    const ys = [...new Set(visible.map(h => h.sy))];
    if (ys.length < 2) continue;
    const far = ys.reduce((a, y) => Math.abs(y - b.ty) > Math.abs(a - b.ty) ? y : a);
    for (const y of ys) if (y !== far) { const h = visible.find(h => h.sy === y); dots.push({ x: h.lane, y, kind: h.kind, src: h.src, tgt: h.tgt }); }
  }
  return dots;
}

// Outputs: a layered layout. A group sits left of everything it contains (rank = longest
// containment chain down to an outbound; column = maxRank − rank). A group with exactly one
// container may instead sit right under it (a short arrow down); that variant is kept only
// if it makes the block smaller. Edges that skip columns take a channel slot per (target,
// column). Columns are packed from the top, then aligned with their neighbours only within
// the height the tallest column already needs.
function layoutExit() {
  const area = $('graph-world').querySelector('.xarea'); if (!area) return null;
  const cards = [...area.querySelectorAll('[data-node]')], ids = new Set(cards.map(c => c.dataset.node));
  const members = new Map();
  for (const id of ids) { const n = graphNode(id); if (n?.group) members.set(id, n.members.filter(m => ids.has(m.to))); }
  const containers = new Map();
  for (const [g, ms] of members) for (const m of ms) if (members.has(m.to)) containers.set(m.to, [...(containers.get(m.to) || []), g]);
  for (const c of cards) c.style.width = COL_W + 'px';
  const heights = new Map(cards.map(c => [c.dataset.node, c.offsetHeight]));
  const sources = graphView.edges.filter(e => ids.has(e.to) && !ids.has(e.from) && graphView.el.has(e.from));
  const rows = new Map(sources.map(e => [e.from, rel(graphView.el.get(e.from)).cy]));
  const areaBox = rel(area);

  const stacks = new Map();
  for (const [g, ms] of members) {
    if (stacks.has(g) && stacks.has(stacks.get(g))) continue; // at most three cards per stack
    const pick = [...ms].sort((a, b) => a.weak - b.weak).find(m => members.has(m.to) && containers.get(m.to).length === 1 && !stacks.has(m.to) && m.to !== g);
    if (pick) stacks.set(pick.to, g);
  }
  const plain = plan(new Map()), stacked = stacks.size ? plan(stacks) : null;
  const best = stacked && stacked.width * stacked.height <= plain.width * plain.height ? stacked : plain;
  graphView.foldY = new Map();
  for (const i of best.items.values()) if (i.card) {
    i.card.style.left = (i.l - areaBox.l) + 'px'; i.card.style.top = (i.top - areaBox.t) + 'px'; i.card.classList.toggle('invalid', best.cyclic.has(i.id) || i.card.classList.contains('missing'));
    const fold = i.card.nextElementSibling?.classList.contains('gfold') ? i.card.nextElementSibling : null;
    if (fold) {
      const top = i.top + i.h - fold.offsetHeight - 5;
      fold.style.left = (i.l - areaBox.l + 8) + 'px'; fold.style.top = (top - areaBox.t) + 'px'; fold.style.width = (COL_W - 14) + 'px';
      graphView.foldY.set(i.id, top + fold.offsetHeight / 2);
    }
  }
  area.style.width = best.width + 'px'; area.style.height = best.height + 'px';
  return best;

  function plan(stacks) {
    stacks = new Map(stacks);
    let rank, cyclic;
    for (;;) {
      rank = new Map(); cyclic = new Set();
      const visiting = new Set();
      // A membership cycle is invalid config; it is marked and kept out of the ranking.
      const rankOf = id => {
        if (rank.has(id)) return rank.get(id);
        if (visiting.has(id)) { cyclic.add(id); return 0; }
        visiting.add(id);
        const m = members.get(id);
        const r = m ? Math.max(0, ...m.map(x => rankOf(x.to) + (stacks.get(x.to) === id ? 0 : 1))) : 0;
        visiting.delete(id); rank.set(id, r); return r;
      };
      for (const id of ids) rankOf(id);
      // A stack holds only if the container's other members leave it in the child's column.
      const broken = [...stacks].filter(([x, p]) => rank.get(x) !== rank.get(p));
      if (!broken.length) break;
      broken.forEach(([x]) => stacks.delete(x));
    }
    const maxRank = Math.max(0, ...rank.values());
    const colOf = id => graphNode(id)?.kind === 'action' ? 0 : maxRank - rank.get(id);
    const edges = sources.map(e => ({ src: e.from, tgt: e.to, kind: e.kind, from: -1, weak: false }));
    for (const [g, ms] of members) for (const m of ms) {
      const stacked = stacks.get(m.to) === g;
      if (stacked || colOf(m.to) > colOf(g)) edges.push({ src: g, tgt: m.to, kind: m.kind, from: colOf(g), stacked, weak: m.weak, folded: m.folded });
      else cyclic.add(g);
    }
    const items = new Map(), y = new Map(rows);
    for (const c of cards) items.set(c.dataset.node, { id: c.dataset.node, col: colOf(c.dataset.node), h: heights.get(c.dataset.node), card: c, preds: [], succs: [], order: items.size });
    for (const e of edges) {
      const chain = [e.src];
      if (!e.stacked) for (let c = e.from + 1; c < colOf(e.tgt); c++) {
        const id = `${e.tgt}@${c}`;
        if (!items.has(id)) items.set(id, { id, col: c, h: 6, dummy: true, soft: true, preds: [], succs: [], order: 1e4 + items.size });
        if (!e.weak) { items.get(id).soft = false; items.get(id).h = 14; }
        chain.push(id);
      }
      chain.push(e.tgt); e.chain = chain;
      if (e.stacked) continue;
      for (let i = 1; i < chain.length; i++) {
        items.get(chain[i]).preds.push({ id: chain[i - 1], soft: e.weak });
        items.get(chain[i - 1])?.succs.push({ id: chain[i], soft: e.weak });
      }
    }
    const cols = Math.max(...[...items.values()].map(i => i.col)) + 1;
    const buses = Array.from({ length: cols }, () => new Set());
    for (const e of edges) if (!e.stacked) for (let i = 1; i < e.chain.length; i++) buses[items.get(e.chain[i]).col].add(e.tgt);
    const colX = [0];
    for (let c = 1; c < cols; c++) colX[c] = colX[c - 1] + COL_W + Math.max(MIN_GAP, 20 + LANE * buses[c].size);
    const childOf = new Map([...stacks].map(([x, p]) => [p, x]));
    const units = [];
    for (const i of items.values()) {
      if (stacks.has(i.id)) continue;
      const ms = [i];
      for (let id = childOf.get(i.id); id && ms.length < 3; id = childOf.get(id)) ms.push(items.get(id));
      let off = 0; for (const m of ms) { m.off = off; off += m.h + STACK_GAP; }
      units.push({ col: i.col, ms, h: off - STACK_GAP, dummy: i.dummy, soft: i.soft, order: i.order });
    }
    const mean = l => l.length ? l.reduce((a, p) => a + y.get(p.id), 0) / l.length : null;
    const want = (u, dir = 'preds', inner = false) => {
      const tops = [];
      for (const m of u.ms) {
        const known = m[dir].filter(p => y.has(p.id) && (!inner || items.has(p.id)));
        const k = mean(known.filter(p => !p.soft)) ?? mean(known);
        if (k != null) tops.push(k - m.off - m.h / 2);
      }
      return tops.length ? tops.reduce((a, b) => a + b) / tops.length : null;
    };
    const place = (u, top) => { u.top = top; for (const m of u.ms) { m.top = top + m.off; y.set(m.id, m.top + m.h / 2); } };
    const spacing = (a, b) => a.dummy || b.dummy ? 6 : 10;
    const top0 = areaBox.t, columns = [];
    for (let c = 0; c < cols; c++) {
      const col = units.filter(u => u.col === c);
      for (const u of col) { const w = want(u); u.key = w == null ? null : w + u.h / 2; }
      // Barycentre order; a straight channel wins ties; nodes nothing points at go last.
      col.sort((a, b) => (a.key ?? 1e9) - (b.key ?? 1e9) || Number(!!(b.dummy && !b.soft)) - Number(!!(a.dummy && !a.soft)) || a.order - b.order);
      let cursor = top0;
      col.forEach((u, k) => { place(u, k ? cursor + spacing(col[k - 1], u) : cursor); cursor = u.top + u.h; });
      columns.push(col);
    }
    const bottom = col => col.length ? col.at(-1).top + col.at(-1).h : top0;
    const H = Math.max(...columns.map(bottom));
    // Alternating sweeps inside the block only: rule rows order the first column, the
    // corridor from the rules bends anyway.
    const rtl = [...columns].reverse();
    for (const [dir, order] of [['succs', rtl], ['preds', columns], ['succs', rtl]]) for (const col of order) {
      col.forEach((u, k) => {
        const w = want(u, dir, true); if (w == null) return;
        const floor = k ? col[k - 1].top + col[k - 1].h + spacing(col[k - 1], u) : top0;
        const t = Math.min(Math.max(w, floor), u.top + H - bottom(col));
        if (t < u.top - .5) place(u, t);
        else if (t > u.top + .5) { const s = t - u.top; for (const v of col.slice(k)) place(v, v.top + s); }
      });
    }
    for (const i of items.values()) { i.l = areaBox.l + colX[i.col]; i.r = i.l + COL_W; }
    return { items, edges, y, cols, colX, cyclic, areaL: areaBox.l, width: colX[cols - 1] + COL_W, height: H - top0 };
  }
}

function pathD(L, hops) {
  const P = L.pts, R = 8, J = 5;
  let d = `M${P[0][0]} ${P[0][1]}`;
  for (let i = 0; i < P.length - 1; i++) {
    const a = P[i], b = P[i + 1], last = i === P.length - 2;
    const dx = Math.sign(b[0] - a[0]), dy = Math.sign(b[1] - a[1]);
    const len = Math.abs(b[0] - a[0]) + Math.abs(b[1] - a[1]);
    const r = last ? 0 : Math.min(R, len / 2, (Math.abs(P[i + 2][0] - b[0]) + Math.abs(P[i + 2][1] - b[1])) / 2);
    if (dy === 0) {
      const xs = [...new Set(hops.filter(h => h.h.a === a && h.h.b === b).map(h => h.x))].sort((p, q) => dx * (p - q));
      for (const x of xs) d += `L${x - dx * J} ${a[1]}A${J} ${J} 0 0 ${dx > 0 ? 1 : 0} ${x + dx * J} ${a[1]}`;
    }
    d += `L${b[0] - dx * r} ${b[1] - dy * r}`;
    if (!last) { const c = P[i + 2]; d += `Q${b[0]} ${b[1]} ${b[0] + Math.sign(c[0] - b[0]) * r} ${b[1] + Math.sign(c[1] - b[1]) * r}`; }
  }
  return d;
}
function simplify(P) {
  const out = [];
  for (const p of P) {
    const last = out.at(-1);
    if (last && Math.abs(last[0] - p[0]) < .5 && Math.abs(last[1] - p[1]) < .5) continue;
    if (out.length >= 2) { const a = out.at(-2); if ((Math.abs(a[0] - last[0]) < .5 && Math.abs(last[0] - p[0]) < .5) || (Math.abs(a[1] - last[1]) < .5 && Math.abs(last[1] - p[1]) < .5)) out.pop(); }
    out.push(p);
  }
  return out;
}
function drawEdges() {
  const world = $('graph-world');
  if (!world || !$('graph').clientWidth || $('graph').closest('[hidden]') || !graphView.nodes.size) return;
  world.querySelector('svg.gedges')?.remove();
  const X = layoutExit(), el = id => graphView.el.get(id), box = id => el(id) && rel(el(id));
  const lines = [], dots = [];
  const route = world.querySelector('.gb-route'), dnsBlock = world.querySelector('.gb-dns'), exit = world.querySelector('.gb-exit'), dsrv = world.querySelector('.gb-dsrv'), inBlock = world.querySelector('.gb-in');
  if (X) {
    const exitBox = rel(exit), start = route ? rel(route).r : inBlock ? rel(inBlock).r : exitBox.l - 120;
    const per = Array.from({ length: X.cols }, () => []);
    for (const e of X.edges) {
      e.hops = [];
      if (e.stacked) { const a = X.items.get(e.src), b = X.items.get(e.tgt), x = a.l + 28; e.hops.push({ pts: [[x, a.top + a.h], [x, b.top - 2]] }); continue; }
      for (let i = 1; i < e.chain.length; i++) {
        const a = e.chain[i - 1], b = X.items.get(e.chain[i]);
        const sy = i === 1 && e.folded ? graphView.foldY.get(a) ?? X.y.get(a) : X.y.get(a);
        const h = { bus: e.tgt, kind: e.kind, src: e.src, tgt: e.tgt, sx: X.items.has(a) ? X.items.get(a).r : box(a).r + 4, sy, tx: b.dummy ? b.l : b.l - 2, ty: X.y.get(b.id) };
        per[b.col].push(h); e.hops.push(h);
      }
    }
    per.forEach((hops, c) => dots.push(...corridor(hops, c ? X.areaL + X.colX[c - 1] + COL_W + 10 : start + 22, c ? X.areaL + X.colX[c] - 10 : exitBox.l - 26)));
    for (const e of X.edges) lines.push({ bus: e.tgt, kind: e.kind, src: e.src, tgt: e.tgt, folded: e.folded, pts: simplify(e.hops.flatMap(h => h.pts)) });
  }
  if (dnsBlock && dsrv) {
    const hops = graphView.edges.filter(e => graphNode(e.to)?.area === 'dns' && el(e.from) && el(e.to)).map(e => { const a = box(e.from), b = box(e.to); return { bus: e.to, kind: ['final', 'reject'].includes(e.kind) ? e.kind : 'dns', src: e.from, tgt: e.to, sx: a.r + 4, sy: a.cy, tx: b.l - 2, ty: b.cy }; });
    dots.push(...corridor(hops, rel(dnsBlock).r + 22, rel(dsrv).l - 26));
    for (const h of hops) lines.push({ bus: h.bus, kind: h.kind, src: h.src, tgt: h.tgt, pts: h.pts });
  }
  if (inBlock && route) {
    const inputs = graphView.edges.filter(e => e.kind === 'input' && el(e.from) && el(e.to)), routeBox = rel(route), lane = rel(inBlock).r + 40;
    for (const e of inputs) { const s = box(e.from), t = box(e.to); lines.push({ bus: 'input', kind: 'input', src: e.from, tgt: e.to, pts: simplify([[s.r, s.cy], [lane, s.cy], [lane, t.cy], [routeBox.l - 2, t.cy]]) }); }
    if (inputs.length > 1) for (const e of inputs.slice(1)) dots.push({ x: lane, y: box(e.from).cy, kind: 'input', src: e.from, tgt: e.to });
  }
  if (route && dnsBlock) {
    const d = rel(dnsBlock), lane = rel(route).l - 34;
    for (const e of graphView.edges.filter(e => e.to === 'dns-entry' && el(e.from))) { const s = box(e.from); lines.push({ bus: 'hijack', kind: 'dns', src: e.from, tgt: 'dns-entry', pts: [[s.l - 4, s.cy], [lane, s.cy], [lane, d.t + 22], [d.l - 2, d.t + 22]] }); }
  }
  const ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns, 'svg');
  svg.classList.add('gedges'); svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('width', world.offsetWidth); svg.setAttribute('height', world.offsetHeight);
  const defs = document.createElementNS(ns, 'defs');
  for (const k of ['route', 'final', 'reject', 'dns', 'input', 'sel', 'cand']) {
    const m = document.createElementNS(ns, 'marker');
    for (const [a, v] of Object.entries({ id: 'gm-' + k, viewBox: '0 0 10 10', refX: '9', refY: '5', markerWidth: '9', markerHeight: '9', orient: 'auto', markerUnits: 'userSpaceOnUse' })) m.setAttribute(a, v);
    const p = document.createElementNS(ns, 'path'); p.setAttribute('d', 'M0 0L10 5L0 10z'); p.classList.add('gtip', 'k-' + k); m.append(p); defs.append(m);
  }
  svg.append(defs);
  const visible = lines.filter(l => l.kind !== 'cand'), hops = crossings(segmentsOf(visible));
  for (const L of [...lines.filter(l => l.kind === 'cand'), ...visible]) {
    if (L.pts.length < 2) continue;
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', pathD(L, L.kind === 'cand' ? [] : hops)); p.setAttribute('class', `edge-line k-${L.kind}`);
    p.setAttribute('marker-end', `url(#gm-${L.kind})`); p.dataset.from = L.src; p.dataset.to = L.tgt; p.dataset.kind = L.kind; if (L.folded) p.dataset.folded = '';
    const title = document.createElementNS(ns, 'title'); title.textContent = `${L.src} → ${L.tgt}`; p.append(title);
    svg.append(p);
  }
  for (const d of dots) {
    const c = document.createElementNS(ns, 'circle');
    c.setAttribute('cx', d.x); c.setAttribute('cy', d.y); c.setAttribute('r', 3.4); c.setAttribute('class', `gjoin k-${d.kind}`);
    c.dataset.from = d.src; c.dataset.to = d.tgt; svg.append(c);
  }
  world.prepend(svg);
  graphView.width = world.offsetWidth; graphView.height = world.offsetHeight;
  if (!graphView.fitted && !restoreGraph()) fitGraph();
  markSelection();
}

// Focus: the element, its edges and, for traffic, the chain of selected members to an outbound.
function focusGraph(id, chip) {
  clearGraphFocus();
  const world = $('graph-world'); if (!world || !id) return;
  const paths = [...world.querySelectorAll('svg.gedges [data-from]')], mark = el => el?.classList.add('hl');
  const markPath = p => { mark(p); mark(graphView.el.get(p.dataset.from)); mark(graphView.el.get(p.dataset.to)); };
  if (chip) mark(chip);
  if (graphNode(id)?.kind === 'rule-set') {
    for (const r of graphView.rows) if (r.dependencies.includes(id)) mark(graphView.el.get(r.id));
  } else {
    const queue = [];
    for (const p of paths) {
      if (p.dataset.kind === 'cand' && p.dataset.from !== id) continue;
      if (p.dataset.from === id || p.dataset.to === id) { markPath(p); if (p.dataset.from === id && p.dataset.kind !== 'cand') queue.push(p.dataset.to); }
    }
    for (const seen = new Set(); queue.length;) {
      const t = queue.shift(); if (seen.has(t)) continue; seen.add(t);
      for (const p of paths) if (p.dataset.from === t && p.dataset.kind === 'sel') { markPath(p); queue.push(p.dataset.to); }
    }
  }
  mark(graphView.el.get(id));
  world.classList.add('focus');
}
// The members a group keeps folded: their links leave from its «ещё K» row.
function focusFolded(fold) {
  clearGraphFocus();
  const world = $('graph-world'), id = `outbound[${fold.dataset.fold}]`;
  for (const p of world.querySelectorAll('svg.gedges .edge-line[data-folded]')) if (p.dataset.from === id) { p.classList.add('hl'); graphView.el.get(p.dataset.to)?.classList.add('hl'); }
  fold.classList.add('hl'); graphView.el.get(id)?.classList.add('hl');
  world.classList.add('focus');
}
function clearGraphFocus() { const world = $('graph-world'); if (!world) return; world.classList.remove('focus'); world.querySelectorAll('.hl').forEach(x => x.classList.remove('hl')); }
function markSelection() {
  for (const [id, e] of graphView.el) { const n = graphNode(id); e.classList.toggle('selected', !!graphSelected && (id === graphSelected || n?.section === graphSelected)); }
}

// Code popovers: any object of the graph or of a connection trace shows the YAML it is written
// as, with its path; editing goes through the object editor.
function configObject(objects, id) {
  const m = /^(route|dns)\.action\[(\d+)\]$/.exec(id), key = m ? `${m[1]}.rules[${m[2]}]` : id;
  const found = objects?.[key];
  return found ? { id: key, path: found.path, value: found.text } : null;
}
function closeGraphPopover() { document.querySelectorAll('.gpop').forEach(p => p.hidden = true); document.querySelectorAll('.tgraph').forEach(g => g.style.minHeight = ''); document.querySelectorAll('.gcard.open,.grow.open,.gset.open').forEach(x => x.classList.remove('open')); }
function openPopover(container, anchor, id, title, note, value, scale = 1) {
  closeGraphPopover();
  const pop = container.querySelector(':scope > .gpop'); if (!pop) return;
  pop.innerHTML = `<header><b></b><span></span><button class="gx" aria-label="${T('Закрыть')}">×</button></header><pre></pre><div class="gacts"><button data-act="edit">${state?.demo ? T('Открыть в редакторе') : T('Редактировать')}</button><button data-act="source">${T('Открыть в исходнике')}</button></div>`;
  pop.querySelector('b').textContent = title; pop.querySelector('header span').textContent = note;
  pop.querySelector('pre').textContent = value === undefined ? T('Объекта с этим тегом нет в конфиге.') : value;
  pop.querySelector('[data-act=edit]').hidden = value === undefined;
  const rule = anchor.matches('.grow:not(.final)') && anchor.parentElement.matches('.grows');
  if (rule && !state?.demo) {
    for (const [label, direction, neighbor] of [
      [T('Выше'), -1, anchor.previousElementSibling],
      [T('Ниже'), 1, anchor.nextElementSibling],
    ]) {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = label;
      button.setAttribute('aria-label', T('Переместить правило ') + label.toLowerCase());
      button.dataset.move = direction;
      button.disabled = !neighbor?.matches('.grow:not(.final)');
      pop.querySelector('.gacts').append(button);
    }
  }
  pop.dataset.node = id;
  const a = anchor.getBoundingClientRect(), c = container.getBoundingClientRect();
  pop.style.left = (a.left - c.left) / scale + 'px'; pop.style.top = (a.bottom - c.top) / scale + 6 + 'px'; pop.style.minWidth = Math.max(260, a.width / scale) + 'px';
  pop.hidden = false; anchor.classList.add('open');
  // The trace box scrolls sideways, so an overflowing popover would add a vertical scrollbar:
  // grow the trace to hold it instead, and keep it inside the box horizontally.
  if (container.classList.contains('tgraph')) {
    pop.style.left = Math.max(8, Math.min(pop.offsetLeft, container.scrollWidth - pop.offsetWidth - 8)) + 'px';
    const need = pop.offsetTop + pop.offsetHeight + 16;
    if (need > container.offsetHeight) container.style.minHeight = need + 'px';
  }
}
function popoverAction(e, pop) {
  const act = e.target.closest('[data-act]')?.dataset.act, id = pop.dataset.node;
  const direction = e.target.closest('[data-move]')?.dataset.move;
  if (direction) {
    const row = graphView.el.get(id);
    const neighbor = direction === '-1' ? row?.previousElementSibling : row?.nextElementSibling;
    if (!neighbor?.matches('.grow:not(.final)')) return;
    const before = direction === '-1' ? neighbor : neighbor.nextElementSibling;
    moveDraftRule(id, before?.matches('.grow:not(.final)') ? before.dataset.node : '', neighbor.dataset.node);
  } else if (e.target.closest('.gx')) {
    const focused = pop.contains(document.activeElement);
    const anchor = pop.parentElement.querySelector('.open');
    closeGraphPopover();
    if (focused) anchor?.focus();
  } else if (act === 'edit') { closeGraphPopover(); maximizeGraph(false); tab('config'); configView(false); if (graphNode(id) || draftGraph.some(n => n.id === id)) { selectObject(id); $('object-editor').scrollIntoView({ block: 'nearest' }); } }
  else if (act === 'source') { closeGraphPopover(); tab('config'); configView(true); $('source').focus(); }
}
function rulePath(n) { return n.kind === 'final' ? `${n.section}.final` : `${n.section}.rules[${n.index}]`; }
function nodeNote(n) {
  if (n.kind === 'rule') return n.rule.rule_set ? 'rule_set: ' + list(n.rule.rule_set).join(', ') : n.continuing ? T('не завершает обработку') : '';
  if (n.kind === 'final') return n.auto ? T('final не задан — первый объект') : '';
  if (n.kind === 'rule-set') { const users = graphView.rows.filter(r => r.dependencies.includes(n.id)).map(rulePath); return users.length ? T('в ') + users.join(', ') : T('не используется'); }
  if (n.kind === 'action') return T('действие правил ') + n.users.join(', ');
  if (n.kind === 'missing') return T('тег не найден');
  if (n.group) { const sel = n.members.filter(m => m.kind === 'sel').map(m => m.tag + (m.net ? ' · ' + m.net : '')); return sel.length ? T('выбран: ') + sel.join(', ') : T('выбор не определён'); }
  return n.unused ? T('не используется') : '';
}
$('graph').addEventListener('click', e => {
  const moved = graphDrag?.moved || graphView.reordered;
  graphView.reordered = false;
  if (moved && e.detail !== 0) return;
  const pop = e.target.closest('.gpop');
  if (pop) return popoverAction(e, pop);
  if (e.target.closest('.gi.grip')) return;
  const fold = e.target.closest('.gfold');
  if (fold) {
    const tag = fold.dataset.fold;
    if (!graphView.open.delete(tag)) graphView.open.add(tag);
    renderGraph(true);
    [...$('graph').querySelectorAll('.gfold')].find(b => b.dataset.fold === tag)?.focus({ preventScroll: true });
    return;
  }
  const target = e.target.closest('[data-node]'), id = target?.dataset.node, n = id && graphNode(id);
  if (!target || !n && id !== 'exit.more') return closeGraphPopover();
  if (id === 'exit.more') { graphView.expanded = true; renderGraph(); return; }
  if (target.classList.contains('open')) return closeGraphPopover();
  const found = configObject(draftObjects, id);
  openPopover($('graph-world'), target, id, found?.path || (n.kind === 'missing' ? n.tag : id), nodeNote(n), found?.value, graphView.scale);
  if (e.detail === 0) $('gpop').querySelector('button:not([disabled]):not([hidden])')?.focus();
});
// The trace shows the active configuration: that is what routed the connection.
$('connection-detail').addEventListener('click', e => {
  const g = e.target.closest('.tgraph'); if (!g) return;
  const pop = e.target.closest('.gpop');
  if (pop) return popoverAction(e, pop);
  const target = e.target.closest('[data-cfg]');
  if (!target || target.classList.contains('open')) return closeGraphPopover();
  const id = target.dataset.cfg, found = configObject(state.objects, id);
  openPopover(g, target, id, found?.path || id, target.dataset.note || '', found?.value);
});
$('graph').addEventListener('mouseover', e => {
  if (graphDrag || rowDrag) return;
  const chip = e.target.closest('.chip[data-ref]'), el = chip || e.target.closest('[data-node]'), fold = e.target.closest('.gfold');
  if (fold) return focusFolded(fold);
  if (!el || el.closest('.gpop')) return clearGraphFocus();
  focusGraph(chip ? chip.dataset.ref : el.dataset.node, chip);
});
$('graph').addEventListener('mouseleave', clearGraphFocus);
addEventListener('keydown', e => {
  if (e.key !== 'Escape') return;
  const pop = document.querySelector('.gpop:not([hidden])');
  if (pop || !$('graph-view').classList.contains('max')) {
    const anchor = pop?.contains(document.activeElement) ? pop.parentElement.querySelector('.open') : null;
    closeGraphPopover();
    anchor?.focus();
    return;
  }
  maximizeGraph(false);
  if (!$('graph-view').contains(document.activeElement)) $('graph-max').focus();
});

// Dragging a rule by its number reorders the rules in the draft; final always stays last.
let rowDrag = null;
function startRowDrag(e) {
  const grip = e.target.closest('.gi.grip'); if (!grip || !state || state.demo || busy) return false;
  const row = grip.closest('.grow'), rows = row.closest('.grows');
  rowDrag = { row, rows, section: rows.dataset.section, pointer: e.pointerId, moved: false };
  row.classList.add('dragging'); closeGraphPopover(); clearGraphFocus(); $('graph').setPointerCapture(e.pointerId);
  return true;
}
function moveRowDrag(e) {
  const d = rowDrag; let before = d.rows.querySelector('.grow.final');
  for (const r of d.rows.querySelectorAll('.grow:not(.final)')) {
    if (r === d.row) continue;
    const b = r.getBoundingClientRect();
    if (e.clientY < b.top + b.height / 2) { before = r; break; }
  }
  if (before === d.row || d.row.nextElementSibling === before) return;
  d.rows.insertBefore(d.row, before); d.moved = true;
  d.rows.querySelectorAll('.grow:not(.final) .gi').forEach((g, i) => g.textContent = i);
  drawEdges();
}
function endRowDrag() {
  const d = rowDrag; rowDrag = null; d.row.classList.remove('dragging');
  graphView.reordered = d.moved;
  if (!d.moved) return;
  d.rows.closest('.gblock').querySelector('.draft').hidden = false;
  const next = d.row.nextElementSibling, before = next && !next.classList.contains('final') ? next.dataset.node : '';
  moveDraftRule(d.row.dataset.node, before);
}
function moveDraftRule(id, before, focusId = '') {
  action(async () => {
    const result = await api('move', { source: $('source').value, id, before });
    setDraft(result.source);
    toast(T('Порядок правил изменён в черновике'));
    await preview();
    if (focusId && !$('config').hidden && !$('graph-view').hidden) graphView.el.get(focusId)?.focus();
  });
}

function transformGraph() {
  const world = $('graph-world'); if (!world) return;
  $('graph').scrollLeft = 0; $('graph').scrollTop = 0;
  world.style.transform = `translate(${graphView.x}px, ${graphView.y}px) scale(${graphView.scale})`;
  $('graph-zoom-label').textContent = Math.round(graphView.scale * 100) + '%';
}
// Below this a card's text is no longer readable: a larger graph is shown from its inputs
// (top left) and panned, rather than squeezed whole into the field.
const READABLE_SCALE = .6;
function fitGraph() {
  const viewport = $('graph'); if (!viewport.clientWidth || viewport.closest('[hidden]') || !graphView.width) return;
  const fit = Math.min(1, (viewport.clientWidth - 24) / graphView.width, (viewport.clientHeight - 24) / graphView.height);
  graphView.scale = Math.max(READABLE_SCALE, fit);
  graphView.x = Math.max(12, (viewport.clientWidth - graphView.width * graphView.scale) / 2);
  graphView.y = Math.max(12, (viewport.clientHeight - graphView.height * graphView.scale) / 2);
  graphView.fitted = true; graphView.manualZoom = false; graphView.moved = false; transformGraph();
}
// The view a person left is kept in this browser and saved only when the page is left: the
// scale, the position and the opened groups. Another configuration keeps only the scale.
const GRAPH_KEY = 'ours.graph';
let savedGraph = null;
try { savedGraph = JSON.parse(localStorage.getItem(GRAPH_KEY)); } catch {}
if (Array.isArray(savedGraph?.open)) graphView.open = new Set(savedGraph.open.filter(t => typeof t === 'string'));
const graphHash = () => { let h = 0; for (const c of [...graphView.nodes.keys()].sort().join('\n')) h = Math.imul(h, 31) + c.charCodeAt(0) | 0; return (h >>> 0).toString(36); };
function restoreGraph() {
  const view = savedGraph?.view, viewport = $('graph'); savedGraph = null;
  if (!view || !Number.isFinite(view.scale) || !viewport.clientWidth) return false;
  graphView.scale = Math.max(.05, Math.min(1.8, view.scale));
  const same = view.graph === graphHash() && Number.isFinite(view.x) && Number.isFinite(view.y);
  const clamp = (v, size, room) => { const a = 12, b = room - size * graphView.scale - 12; return Math.min(Math.max(v, Math.min(a, b)), Math.max(a, b)); };
  graphView.x = same ? clamp(view.x, graphView.width, viewport.clientWidth) : 12;
  graphView.y = same ? clamp(view.y, graphView.height, viewport.clientHeight) : 12;
  graphView.fitted = true; graphView.manualZoom = true; graphView.moved = true; transformGraph();
  return true;
}
function saveGraph() {
  if (!graphView.nodes.size) return;
  const view = graphView.fitted && (graphView.manualZoom || graphView.moved) ? { graph: graphHash(), scale: graphView.scale, x: graphView.x, y: graphView.y } : null;
  try { localStorage.setItem(GRAPH_KEY, JSON.stringify({ view, open: [...graphView.open] })); } catch {}
}
addEventListener('pagehide', saveGraph);
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') saveGraph(); });
// Expanded, the graph takes the whole window above the rest of the page; the point in the
// middle of the field stays in the middle, a fitted graph is fitted again.
function maximizeGraph(on) {
  const view = $('graph-view'), field = $('graph'), button = $('graph-max');
  if (view.classList.contains('max') === on) return;
  const s = graphView.scale, cx = (field.clientWidth / 2 - graphView.x) / s, cy = (field.clientHeight / 2 - graphView.y) / s;
  closeGraphPopover();
  view.classList.toggle('max', on); document.body.classList.toggle('graph-max', on);
  button.textContent = on ? T('Свернуть') : T('Развернуть'); button.setAttribute('aria-pressed', on);
  if (graphView.manualZoom || graphView.moved) { graphView.x = field.clientWidth / 2 - cx * s; graphView.y = field.clientHeight / 2 - cy * s; transformGraph(); }
  else fitGraph();
}
$('graph-max').onclick = () => maximizeGraph(!$('graph-view').classList.contains('max'));
// Zooms by `factor` keeping the point (x, y) of the field where it is.
function zoomAt(factor, x, y) {
  graphView.manualZoom = true;
  const old = graphView.scale;
  graphView.scale = Math.max(.05, Math.min(1.8, old * factor));
  graphView.x = x - (x - graphView.x) * graphView.scale / old;
  graphView.y = y - (y - graphView.y) * graphView.scale / old;
  transformGraph();
}
function zoomGraph(factor) { zoomAt(factor, $('graph').clientWidth / 2, $('graph').clientHeight / 2); }
const fieldPoint = (x, y) => { const v = $('graph'), r = v.getBoundingClientRect(); return [x - r.left - v.clientLeft, y - r.top - v.clientTop]; };
$('graph').addEventListener('wheel', e => {
  e.preventDefault();
  const delta = e.deltaY * (e.deltaMode === 1 ? 40 : e.deltaMode === 2 ? 400 : 1);
  zoomAt(Math.exp(-delta / 500), ...fieldPoint(e.clientX, e.clientY));
}, { passive: false });
// Two fingers zoom around the point between them.
const touches = new Map(); let pinch = null;
const spread = () => { const [a, b] = [...touches.values()]; return { d: Math.hypot(a.x - b.x, a.y - b.y), x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 }; };
$('graph-zoom-in').onclick = () => zoomGraph(1.2);
$('graph-zoom-out').onclick = () => zoomGraph(1 / 1.2);
$('graph-fit').onclick = () => fitGraph();
// Cards are laid out, not placed: the pointer pans the field or reorders a rule.
let graphDrag;
$('graph').addEventListener('pointerdown', e => {
  if (e.pointerType === 'touch') {
    touches.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (touches.size === 2) { graphDrag = null; pinch = spread(); e.preventDefault(); return; }
  }
  if (e.button !== 0) return;
  if (startRowDrag(e)) { e.preventDefault(); return; }
  if (e.target.closest('[data-node],#gpop,.gfold')) return;
  e.preventDefault(); window.getSelection()?.removeAllRanges(); $('graph').focus({ preventScroll: true });
  graphDrag = { pointer: e.pointerId, startX: e.clientX, startY: e.clientY, x: graphView.x, y: graphView.y, moved: false };
});
$('graph').addEventListener('pointermove', e => {
  if (touches.has(e.pointerId)) {
    touches.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (pinch && touches.size === 2) { e.preventDefault(); const now = spread(); if (pinch.d) zoomAt(now.d / pinch.d, ...fieldPoint(now.x, now.y)); pinch = now; return; }
  }
  if (rowDrag && e.pointerId === rowDrag.pointer) { e.preventDefault(); moveRowDrag(e); return; }
  if (!graphDrag || e.pointerId !== graphDrag.pointer) return;
  const d = graphDrag, dx = e.clientX - d.startX, dy = e.clientY - d.startY;
  if (!d.moved && Math.hypot(dx, dy) < 5) return;
  e.preventDefault(); d.moved = true; $('graph').setPointerCapture(e.pointerId);
  graphView.x = d.x + dx; graphView.y = d.y + dy; graphView.moved = true; transformGraph();
});
$('graph').addEventListener('click', e => { if (graphDrag?.moved && e.detail !== 0) { e.stopImmediatePropagation(); e.preventDefault(); } }, true);
const untouch = e => { touches.delete(e.pointerId); if (touches.size < 2) pinch = null; };
$('graph').addEventListener('pointerup', untouch);
$('graph').addEventListener('pointercancel', untouch);
$('graph').addEventListener('pointerup', () => { if (rowDrag) { endRowDrag(); return; } const last = graphDrag; setTimeout(() => { if (graphDrag === last) graphDrag = null; }, 0); });
$('graph').addEventListener('pointercancel', () => { if (rowDrag) { rowDrag.row.classList.remove('dragging'); rowDrag = null; renderGraph(); } graphDrag = null; });
$('graph').addEventListener('keydown', e => {
  if (e.target !== $('graph') || !['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(e.key)) return;
  e.preventDefault(); graphView.x += e.key === 'ArrowLeft' ? 48 : e.key === 'ArrowRight' ? -48 : 0; graphView.y += e.key === 'ArrowUp' ? 48 : e.key === 'ArrowDown' ? -48 : 0; graphView.moved = true; transformGraph();
});
$('graph').addEventListener('selectstart', e => e.preventDefault());
$('graph').addEventListener('dragstart', e => e.preventDefault());
new ResizeObserver(() => requestAnimationFrame(() => { if (!graphView.manualZoom) fitGraph(); })).observe($('graph'));
function selectObject(id){
 const node=graphNode(id)||draftGraph.find(n=>n.id===id);if(!node)return;graphSelected=id;markSelection();
 $('object-editor').hidden=false;$('object-title').textContent=node.id;
 const links=$('object-links');links.textContent=node.kind==='rule'?T('Условия → ')+node.action:node.kind==='final'?T('Маршрут по умолчанию'):node.kind==='missing'?T('Тег не найден в конфиге'):T('Зависит от: ')+(node.dependencies.join(', ')||T('нет'));
 if(node.kind==='rule')for(const dep of node.dependencies.filter(d=>d.startsWith('rule-set['))){const link=document.createElement('button');link.textContent=dep;link.onclick=()=>selectObject(dep);links.append(' ',link);}
 const found=node.kind==='missing'?null:configObject(draftObjects,node.kind==='action'?`${node.section}.rules[${node.users[0]}]`:id);
 object=found;$('object-error').hidden=true;$('object-form').hidden=!object;if(!object)return;
 $('object-source').value=found.value;$('object-source').readOnly=!!state?.demo;$('object-form').querySelector('button[type=submit]').disabled=!!state?.demo;
 $('object-fields').innerHTML='';
}
// An error of the edit stands by the form it came from; its position is in the whole draft.
$('object-form').onsubmit=e=>{e.preventDefault();$('object-error').hidden=true;action(async()=>{let result;try{result=await api('edit',{source:$('source').value,id:object.id,text:$('object-source').value});}catch(e){$('object-error').innerHTML=errorHtml(e);$('object-error').hidden=false;e.shown=true;throw e;}setDraft(result.source);toast(T('Объект обновлён в черновике'));await preview();});};
function configView(source){if(source)maximizeGraph(false);$('graph-view').hidden=source;$('source-view').hidden=!source;$('show-source').setAttribute('aria-pressed',source);$('show-graph').setAttribute('aria-pressed',!source);}
$('show-source').onclick=()=>configView(true);$('show-graph').onclick=()=>{configView(false);if($('source').value!==state?.source)action(preview);};
const CHANGES={added:T('добавлен'),removed:T('удалён'),updated:T('изменён'),dependency:T('изменились зависимости')},PLAN_ACTIONS={keep:T('сохранить'),close:T('закрыть'),'close TCP':T('закрыть (TCP)'),'reroute UDP':T('перенаправить (UDP)')};
async function preview(){const source=$('source').value;const revision=state.revision;$('preview-result').hidden=false;$('preview-result').textContent=T('Проверка конфигурации…');$('apply').disabled=true;let result;try{result=await api('preview',{source});}catch(e){$('preview-result').innerHTML=`<p class="bad">${errorHtml(e)}</p>`;if(!inView($('preview-result')))$('preview-result').scrollIntoView({block:'nearest'});e.shown=true;throw e;}draftConfig=model(result.config);draftGraph=result.graph;draftObjects=result.objects;renderGraph();previewSource=source;previewRevision=revision;
 $('preview-result').innerHTML=`<h3>${result.changes.length?T('Изменения компонентов'):T('Компоненты не требуют пересборки')}</h3>${result.changes.length?`<ul>${result.changes.map(c=>`<li><b>${esc(c.id)}</b> — ${esc(CHANGES[c.change]||c.change)}${c.causes?.length?': '+esc(c.causes.join(', ')):''}</li>`).join('')}</ul>`:''}<p class="note">${T('Без изменений:')} ${result.kept}${T('. Пользователи и другие настройки могут обновляться на месте.')}</p><p>${T('Соединения сейчас:')} <b>${result.impact.kept} ${T('сохранить')}</b> · <b>${result.impact.closed} ${T('закрыть')}</b> · <b>${result.impact.moved} ${T('перенаправить UDP')}</b>.</p><p class="note">${T('Оценка по текущему снимку. Новые rule-set ещё не загружены, результаты проб и соединения могут измениться до применения.')}</p><details><summary>${T('Соединения в плане (до 128)')}</summary><ul>${result.impact.examples.map(c=>`<li>#${esc(c.id)} → ${esc(PLAN_ACTIONS[c.action]||c.action)}</li>`).join('')}</ul></details>`;$('apply').disabled=source!==$('source').value||revision!==state.revision;}
$('preview').onclick=()=>action(preview);
$('apply').onclick=()=>action(async()=>{if(previewSource!==$('source').value||previewRevision!==state.revision)throw Error(T('Сначала проверьте текущую версию черновика'));const result=await api('apply',{source:previewSource});state.source=$('source').value;invalidate();toast(T`Применено · ${result.closed} закрыто · ${result.kept} сохранено`);});
$('rollback').onclick = () => {
  if (busy) return;
  const draftNote = draftDirty() ? T(' Неприменённый черновик сохранится.') : '';
  if (!confirm(T('Вернуть процесс к предыдущей версии? Некоторые соединения могут закрыться.') + draftNote)) return;
  action(async () => {
    await api('rollback', {});
    toast(T('Предыдущая версия восстановлена в процессе'));
  });
};
$('save').onclick=()=>action(async()=>{await api('save',{});toast(T('Активный конфиг сохранён в исходный файл'));});
$('download').onclick=()=>{const url=URL.createObjectURL(new Blob([$('source').value],{type:'application/yaml'}));const a=document.createElement('a');a.href=url;a.download='config.yaml';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};
// Rows are kept per connection id and updated cell by cell, so polling neither rebuilds
// thousands of rows nor drops focus or a text selection; only the first `connLimit` are drawn.
const CONN_PAGE=200,connRows=new Map(),connIndex=new WeakMap(),connSort={key:'',dir:1};let connLimit=CONN_PAGE;
const connKey={id:c=>Number(c.id)||0,destination:c=>c.destination,route:c=>c.chain.join(' → '),traffic:c=>c.up+c.down,time:c=>c.elapsed_ms};
function connText(c){const d=traceDecision(c);return[c.id,'#'+c.id,c.destination,c.domain,c.source,c.original,c.fake,c.reverse,...(c.resolved||[]),c.inbound,c.network,c.protocol,stateText(c),...c.chain,d?`rule[${d.index}] ${d.rule} ${d.action}`:''].filter(Boolean).join('\n').toLowerCase();}
function connMatch(c,filter){let text=connIndex.get(c);if(text===undefined)connIndex.set(c,text=connText(c));return text.includes(filter);}
// The tracker's states and reasons; an error is the server's own text.
const STATES={routing:T('выбор маршрута'),dialing:T('соединение с выходом'),active:T('активно'),closed:T('завершено'),rejected:T('отклонено'),failed:T('не удалось соединиться'),error:T('ошибка')};
const REASONS={default:T('правилом'),drop:T('правилом, без ответа'),reply:T('правилом, с ответом'),dashboard:T('закрыто из дашборда'),reload:T('закрыто при смене конфига'),'no counters':T('без счётчиков HTTP-прокси')};
function stateText(c){const reason=REASONS[c.reason]||c.reason;if(c.state==='closed'&&REASONS[c.reason])return reason;return (STATES[c.state]||c.state)+(reason?(c.state==='rejected'&&REASONS[c.reason]?' ':': ')+reason:'');}
function routeText(c){return c.chain.join(' → ')||(c.state==='rejected'?T('Отклонено'):c.state==='failed'?T('Нет соединения с выходом'):c.closed?'—':T('Выбор маршрута…'));}
function duration(ms){const s=Math.floor(ms/1000),m=Math.floor(s/60),h=Math.floor(m/60),pad=n=>String(n).padStart(2,'0');
 return s<10?(ms/1000).toLocaleString(LANG,{minimumFractionDigits:1,maximumFractionDigits:1})+T('с'):s<60?s+T('с'):m<60?T`${m}м ${pad(s%60)}с`:h<24?T`${h}ч ${pad(m%60)}м`:T`${Math.floor(h/24)}д ${h%24}ч`;}
function connCells(c){const events=['rejected','failed','error'].includes(c.state)?` · <button type="button" class="link" data-events="${esc(c.id)}">${T('события')}</button>`:'';return[`${esc(c.network)} · ${esc(c.protocol||'—')}`,`${esc(c.destination)}<span class="note mono">${esc(c.source)}</span>`,`${esc(routeText(c))}<span class="note">${esc(c.inbound)}</span>`,`↑ ${bytes(c.up)}<br>↓ ${bytes(c.down)}<span class="note">${bytes(c.up_rate||0)}/s ↑ · ${bytes(c.down_rate||0)}/s ↓</span>`,`${duration(c.elapsed_ms)}<span class="note">${esc(stateText(c))}${events}</span>`];}
function connRow(c){let row=connRows.get(c.id);if(!row){const tr=document.createElement('tr');tr.innerHTML=`<td><button data-detail="${esc(c.id)}" class="mono">#${esc(c.id)}</button><span class="note"></span></td><td></td><td></td><td class="mono"></td><td></td><td></td>`;row={tr,cells:[tr.cells[0].lastChild,...[...tr.cells].slice(1,5)],html:[]};connRows.set(c.id,row);}
 connCells(c).forEach((html,i)=>{if(row.html[i]!==html){row.html[i]=html;row.cells[i].innerHTML=html;}});
 const close=!c.closed&&!c.synthetic,cell=row.tr.cells[5];if(close!==!!cell.firstChild)cell.innerHTML=close?`<button data-close="${esc(c.id)}">${T('Закрыть')}</button>`:'';return row.tr;}
function renderConnections(){if($('connections').hidden)return;const filter=$('filter').value.toLowerCase().trim(),mode=$('connection-state').value;
 let rows=state.connections.filter(c=>(mode==='all'||(mode==='closed')===c.closed)&&(!filter||connMatch(c,filter)));
 if(connSort.key){const key=connKey[connSort.key],dir=connSort.dir;rows=rows.map((c,i)=>[key(c),i,c]).sort((a,b)=>(typeof a[0]==='string'?a[0].localeCompare(b[0]):a[0]-b[0])*dir||a[1]-b[1]).map(x=>x[2]);}
 const shown=rows.slice(0,connLimit),body=$('connection-rows');
 $('connection-count').textContent=shown.length<rows.length?T`${shown.length} из ${rows.length}`:rows.length+T(' показано');
 $('connection-more').hidden=shown.length>=rows.length;$('connection-more').textContent=T`Показать ещё ${Math.min(CONN_PAGE,rows.length-shown.length)}`;
 const live=new Set(state.connections.map(c=>c.id));for(const id of connRows.keys())if(!live.has(id))connRows.delete(id);
 const trs=shown.length?shown.map(connRow):[renderConnections.empty??=Object.assign(document.createElement('tr'),{innerHTML:T('<td colspan="6" class="empty">Соединений по этому фильтру нет.</td>')})];
 trs.forEach((tr,i)=>{if(body.children[i]!==tr)body.insertBefore(tr,body.children[i]||null);});while(body.children.length>trs.length)body.lastChild.remove();
 for(const th of document.querySelectorAll('#connections th')){const key=th.querySelector('[data-sort]')?.dataset.sort;if(key&&key===connSort.key)th.setAttribute('aria-sort',connSort.dir>0?'ascending':'descending');else th.removeAttribute('aria-sort');}
 renderDetail();}
$('connection-rows').onclick=e=>{const detail=e.target.closest('[data-detail]'),close=e.target.closest('[data-close]'),events=e.target.closest('[data-events]');
 if(events){$('event-level').value='';$('event-filter').value='['+events.dataset.events+']';tab('events');renderEvents();}
 if(detail){selectedId=detail.dataset.detail;renderDetail();$('connection-detail').scrollIntoView({block:'nearest'});}
 if(close)action(async()=>{await api('close',{id:close.dataset.close});toast(T('Соединение закрывается'));});};
for(const b of document.querySelectorAll('#connections [data-sort]'))b.onclick=()=>{const key=b.dataset.sort;connSort.dir=connSort.key===key?-connSort.dir:key==='destination'||key==='route'?1:-1;connSort.key=key;state&&renderConnections();};
$('connection-more').onclick=()=>{connLimit+=CONN_PAGE;renderConnections();};
function renderDetail(){if(!selectedId)return;const c=state.connections.find(c=>c.id===selectedId);$('connection-detail').hidden=false;if(!c){renderDetail.html='';$('connection-detail').textContent=T('Соединение вытеснено из ограниченной истории.');return;}
 // Polling re-renders every 2 s; an unchanged detail keeps its DOM, open popover included.
 const html=`<h3>${c.synthetic?T('Демо-соединение'):T('Соединение')} #${esc(c.id)}</h3><div class="detail-grid">${[[T('Источник'),c.source],[T('Исходное назначение'),c.original],[T('Назначение'),c.destination],['Inbound',c.inbound],[T('Цепочка'),c.chain.join(' → ')],['DNS / sniff',c.resolved.join(', ')+' '+c.domain],[T('Состояние'),stateText(c)],[T('Начало'),c.started_ms?new Date(c.started_ms).toLocaleString(LANG):''],[T('Длительность'),duration(c.elapsed_ms)]].map(([k,v])=>`<div><span class="note">${k}</span><br>${esc(v||'—')}</div>`).join('')}</div><h3>${c.synthetic?T('Трассировка симуляции (explain)'):T('Фактическая трассировка правил')}</h3>${traceGraphHtml(c)}<details class="trace-list"${traceListOpen?' open':''}><summary>${T('Списком')}</summary>${traceHtml(c.trace)}</details><p class="note">${c.synthetic?T('Синтетические метаданные и счётчики. Правила проверены настоящим explain, remote rule-set взяты из локальных снимков. '):''}${c.trace_truncated?T('Трассировка сокращена: достигнут лимит шагов или общий бюджет памяти. '):''}${c.synthetic?T('Цепочка outbound в демо соответствует настроенному выбору selector.'):T('До 128 шагов. Выбор записан при маршрутизации; после reload цепочка показывает исходный выбор.')}</p><button id="find-rule">${T('Открыть правила в конфиге')}</button>`;
 if(html===renderDetail.html)return;renderDetail.html=html;$('connection-detail').innerHTML=html;$('find-rule').onclick=()=>{tab('config');configView(false);const decided=traceDecision(c),id=decided?'route.rules['+decided.index+']':'route.final';if(graphNode(id))selectObject(id);else{const n=draftGraph.find(n=>n.kind==='route');if(n)selectObject(n.id);}};
 $('connection-detail').querySelector('.trace-list').ontoggle=e=>{traceListOpen=e.target.open;};
 for(const b of $('connection-detail').querySelectorAll('[data-expand]'))b.onclick=()=>{traceExpanded.add(b.dataset.expand);renderDetail();};
 drawTraceGraph();}
// A connection trace as a cut-down config graph: the inbound, only the rules that were
// evaluated, and the chain that carried the connection (or the final action).
const traceExpanded=new Set();let traceListOpen=false;
function ipValue(ip){
 ip=ip.replace(/^\[|\]$/g,'');
 if(ip.includes(':')){const [head,tail='']=ip.split('::'),h=head?head.split(':'):[],t=tail?tail.split(':'):[];if(!ip.includes('::')&&h.length!==8)return null;return{v6:true,n:[...h,...Array(Math.max(0,8-h.length-t.length)).fill('0'),...t].reduce((n,p)=>n*65536n+BigInt(parseInt(p||'0',16)||0),0n)};}
 const p=ip.split('.').map(Number);return p.length===4&&p.every(x=>Number.isInteger(x)&&x>=0&&x<256)?{v6:false,n:p.reduce((n,x)=>n*256n+BigInt(x),0n)}:null;
}
function inRange(ip,cidr){const [base,bits]=cidr.split('/'),a=ipValue(ip),b=ipValue(base);if(!a||!b||a.v6!==b.v6)return false;const width=a.v6?128n:32n,shift=width-BigInt(bits??width);return(a.n>>shift)===(b.n>>shift);}
const hostOf=address=>(/^\[(.*)\]:\d+$/.exec(address)||/^(.*):\d+$/.exec(address)||[,address])[1];
function fakePool(ip){for(const [i,s] of (state.config?.dns?.servers||[]).entries())if(dnsServerType(s)==='fakeip'&&[s.inet4_range,s.inet6_range].some(r=>r&&inRange(ip,r)))return s.tag||String(i);return null;}
// How the destination domain became known before the rules: a FakeIP address taken for its
// domain, a reverse-mapped real address, or a pool address nobody was given (rejected).
function traceStep(c){
 const name=c.domain||hostOf(c.destination||''),card=(cls,title,sub,why,cfg)=>`<div class="gcard dnss${cls}" data-step data-cfg="${esc(cfg)}" data-note="${esc(why)}" title="${esc(why)}"><span class="gline"><b>${esc(title)}</b></span><span class="t">${esc(sub)}</span></div>`;
 if(c.fake){const ip=hostOf(c.fake),tag=fakePool(ip);return{html:card('','FakeIP · '+(tag||'fakeip'),`${ip} → ${name}`,T('Клиент подключился к адресу из пула FakeIP; домен восстановлен до правил'),`dns-server[${tag}]`)};}
 if(c.reverse)return{html:card('','reverse mapping',`${c.reverse} → ${name}`,T('Домен восстановлен по последнему DNS-ответу для этого адреса (reverse_mapping)'),'dns.reverse_mapping')};
 const host=hostOf(c.original||''),tag=host&&fakePool(host);
 return tag?{html:card(' invalid','FakeIP · '+tag,T`${host} → запись не найдена`,T('Адрес из пула FakeIP, которого никому не выдавали: соединение закрыто до правил. Включите секцию cache, чтобы записи переживали перезапуск'),`dns-server[${tag}]`),missing:true}:null;
}
function traceDecision(c){const last=(c.trace||[]).at(-1);return last&&last.matched&&!CONTINUING.route.includes(last.action)?last:null;}
function traceGraphHtml(c){
 const trace=c.trace||[],decided=traceDecision(c),cfg=state.config||{},step=traceStep(c);
 const ruleText=s=>esc(s).replace(/(^|[ (])([a-z_]+)=/g,'$1<span class="k">$2</span> ');
 const target=a=>/^route\((.*)\)$/.exec(a)?.[1]??a;
 const row=t=>{const cont=CONTINUING.route.includes(t.action),decision=t===decided;
  const pill=!t.matched?T('<span class="pill cont">не совпало</span>'):cont?`<span class="pill cont">${esc(t.action)} ↓</span>`:t.action==='reject'?'<span class="pill rej">reject</span>':t.action==='hijack-dns'?'<span class="pill dns">hijack-dns</span>':`<span class="pill">${esc(target(t.action))}</span>`;
  return `<div class="grow ${t.matched?'hit':'miss'}${decision?' decision':' noport'}" data-cfg="route.rules[${t.index}]" data-note="${esc(t.why||(t.matched?T('совпало'):T('не совпало')))}" title="${esc(t.why||t.rule)}"><span class="gi">${t.index}</span><span class="gc">${ruleText(t.rule)}</span>${pill}</div>`;};
 const rows=[];
 for(let i=0;i<trace.length;){
  let j=i;while(j<trace.length&&!trace[j].matched)j++;
  // Long runs of misses collapse: the trace is about what matched.
  if(j-i>=4&&!traceExpanded.has(c.id)){const s=trace.slice(i,j);rows.push(`<button class="grow skip noport" data-expand="${esc(c.id)}"><span class="gi">${s[0].index}–${s.at(-1).index}</span><span class="gc"><span class="k">${counted(s.length,T('правило'),T('правила'),T('правил'))} ${T('не совпало · показать')}</span></span></button>`);i=j;}
  else for(;i<j;i++)rows.push(row(trace[i]));
  if(i<trace.length)rows.push(row(trace[i++]));
 }
 if(!decided&&c.chain.length)rows.push(`<div class="grow final hit decision" data-cfg="route.final" data-note="${T('ни одно правило не завершило маршрут')}"><span class="gi">∗</span><span class="gc"><span class="k">${T('final — правила не совпали')}</span></span><span class="pill">${esc(c.chain[0])}</span></div>`);
 if(!rows.length)rows.push(`<div class="grow noport"><span class="gi">—</span><span class="gc"><span class="k">${c.trace_truncated?T('трассировка сокращена'):T('правила не проверялись')}</span></span></div>`);
 const outs=new Map([...(cfg.outbounds||[]).map((o,i)=>[o.tag||String(i),['outbound',o]])]);
 const card=(cls,title,sub,ref='',note='')=>`<div class="gcard ${cls}" data-chain${ref?` data-cfg="${esc(ref)}" data-note="${esc(note)}"`:''}><span class="gline"><b>${esc(title)}</b></span>${sub?`<span class="t">${esc(sub)}</span>`:''}</div>`;
 const by=decided?`route.rules[${decided.index}]`:'';
 let chain=c.chain.map((tag,k)=>{const [kind,o]=outs.get(tag)||[];if(!o)return tag==='reject'?card('action reject','reject','',by,T('действие правила')):card('leaf',tag,'',`outbound[${tag}]`);const next=c.chain[k+1];return card(GROUP_TYPES.includes(o.type)?'group':'leaf',tag,(GROUP_TYPES.includes(o.type)?rankName(o):o.type)+(o.server?` · ${o.server}${o.server_port?':'+o.server_port:''}`:''),`${kind}[${tag}]`,next?T('выбран: ')+next:'');});
 if(!chain.length&&decided?.action==='hijack-dns')chain=[card('dnss','DNS','hijack-dns → dns.rules',by,T('действие правила'))];
 if(!chain.length&&step?.missing)chain=[card('action reject','reject',T('FakeIP: запись не найдена'))];
 const inbound=(cfg.inbounds||[]).find((v,i)=>(v.tag||String(i))===c.inbound);
 return `<div class="tscroll"><div class="tgraph${step?' with-step':''}"><div class="tcol">${card('inbound',c.inbound||'—',inbound?.type||'',`inbound[${c.inbound}]`).replace(' data-chain',' data-in')}</div>${step?`<div class="tstep">${step.html}</div>`:''}<section class="gblock trules"><header><b>route.rules</b><span>${trace.length} ${T('проверено')}${c.trace_truncated?T(' · сокращено'):''}</span></header><div class="grows">${rows.join('')}</div></section><div class="tchain">${chain.join('')||T('<span class="note">Выбор маршрута…</span>')}</div><div class="gpop" hidden></div></div></div>`;
}
function drawTraceGraph(){
 const g=$('connection-detail').querySelector('.tgraph');if(!g||!g.offsetWidth)return;
 g.querySelector('svg.gedges')?.remove();
 const base=g.getBoundingClientRect(),r=el=>{const b=el.getBoundingClientRect();return{l:b.left-base.left,r:b.right-base.left,cy:(b.top+b.bottom)/2-base.top};};
 const lines=[],link=(a,b,kind)=>{if(!a||!b)return;const s=r(a),t=r(b),x=(s.r+t.l)/2;lines.push({kind,pts:Math.abs(s.cy-t.cy)<1?[[s.r,s.cy],[t.l-2,t.cy]]:[[s.r,s.cy],[x,s.cy],[x,t.cy],[t.l-2,t.cy]]});};
 const chain=[...g.querySelectorAll('[data-chain]')],decision=g.querySelector('.grow.decision');
 const step=g.querySelector('[data-step]');
 link(g.querySelector('[data-in]'),step||g.querySelector('.grow'),'input');
 if(step&&step.classList.contains('invalid'))link(step,chain[0],'reject');else link(step,g.querySelector('.grow'),'dns');
 link(decision,chain[0],chain[0]?.classList.contains('reject')?'reject':chain[0]?.classList.contains('dnss')?'dns':decision?.classList.contains('final')?'final':'route');
 for(let i=1;i<chain.length;i++)link(chain[i-1],chain[i],'sel');
 const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg');svg.classList.add('gedges');svg.setAttribute('aria-hidden','true');svg.setAttribute('width',g.scrollWidth);svg.setAttribute('height',g.scrollHeight);
 const defs=document.createElementNS(ns,'defs');
 for(const k of ['route','final','reject','dns','input','sel']){const m=document.createElementNS(ns,'marker');for(const [a,v] of Object.entries({id:'tm-'+k,viewBox:'0 0 10 10',refX:'9',refY:'5',markerWidth:'9',markerHeight:'9',orient:'auto',markerUnits:'userSpaceOnUse'}))m.setAttribute(a,v);const p=document.createElementNS(ns,'path');p.setAttribute('d','M0 0L10 5L0 10z');p.classList.add('gtip','k-'+k);m.append(p);defs.append(m);}
 svg.append(defs);
 for(const L of lines){const p=document.createElementNS(ns,'path');p.setAttribute('d',pathD(L,[]));p.setAttribute('class','edge-line k-'+L.kind);p.setAttribute('marker-end',`url(#tm-${L.kind})`);svg.append(p);}
 g.prepend(svg);
}
$('filter').oninput=$('connection-state').onchange=()=>{connLimit=CONN_PAGE;state&&renderConnections();};
function renderEvents(){const level=$('event-level').value,filter=$('event-filter').value.toLowerCase();const events=state.events.filter(e=>(!level||e.level===level)&&e.message.toLowerCase().includes(filter));const known=new Set(state.connections.map(c=>c.id)),when=e=>{const t=new Date(e.time_ms);return e.time_ms?`<time datetime="${t.toISOString()}" title="${esc(t.toLocaleString(LANG))}">${t.toLocaleTimeString(LANG)}</time>`:'';};
 // `[id]` opens the connection while the tracker still holds it.
 const message=m=>esc(m).replace(/^\[(\d+)\]/,(all,id)=>known.has(id)?`<button type="button" class="link mono" data-conn="${id}">${all}</button>`:all);
 $('event-rows').innerHTML=events.length?events.map(e=>`<div class="event">${when(e)}<span class="badge ${e.level==='ERROR'?'bad':e.level==='WARN'?'warn':''}">${esc(e.level)}</span><span class="message mono">${message(e.message)}</span></div>`).join(''):T('<div class="empty">Событий по этому фильтру нет.</div>');}
$('event-rows').onclick=e=>{const link=e.target.closest('[data-conn]');if(!link)return;selectedId=link.dataset.conn;$('filter').value='';$('connection-state').value='all';tab('connections');$('connection-detail').scrollIntoView({block:'nearest'});};
$('event-level').onchange=()=>state&&renderEvents();$('event-filter').oninput=()=>state&&renderEvents();
refresh();setInterval(()=>{if(!paused&&!document.hidden)refresh();},2000);

const CLIENT_FORMATS={wg:'WireGuard (.conf)',awg:'AmneziaWG (.conf)','sing-box':'sing-box (endpoint)',xray:'Xray (outbound)'};
function warningsHtml(r){return (r.warnings||[]).map(w=>`<p class="bad">${esc(w)}</p>`).join('');}
function clientHtml(r){const f=r.formats||{},u=r.unavailable||{};
 return `<h3>${esc(r.name||T('Клиент'))} <span class="note mono">${esc(r.public_key)}</span></h3>${warningsHtml(r)}${f.qr?`<div class="qr">${f.qr}</div>`:''}`+Object.entries(CLIENT_FORMATS).map(([k,t])=>f[k]?`<details ${k===(f.wg?'wg':'awg')?'open':''}><summary>${t} <button type="button" data-copy="${esc(k)}">${T('Копировать')}</button></summary><pre class="mono">${esc(f[k])}</pre></details>`:(u[k]?`<p class="note">${t}: ${esc(u[k])}</p>`:'')).join('');}
function linksHtml(r){return warningsHtml(r)+(r.links||[]).map(l=>`<details><summary><b>${esc(l.name)}</b> <button type="button" data-link="${esc(l.link)}">${T('Копировать')}</button></summary><div class="qr">${l.qr}</div><pre class="mono">${esc(l.link)}</pre></details>`).join('')+`<details><summary>${T('Подписка (base64)')} <button type="button" data-link="${esc(r.subscription)}">${T('Копировать')}</button></summary><pre class="mono">${esc(r.subscription)}</pre></details>`;}
function showClient(html,result){const box=$('client-result');box.innerHTML=html;box.hidden=false;
 for(const b of box.querySelectorAll('[data-copy]'))b.onclick=e=>{e.preventDefault();navigator.clipboard?.writeText(result.formats[b.dataset.copy]);toast(T('Скопировано'));};
 for(const b of box.querySelectorAll('[data-link]'))b.onclick=e=>{e.preventDefault();navigator.clipboard?.writeText(b.dataset.link);toast(T('Скопировано'));};}
async function renderClients(){const list=await api('clients');const endpoints=list.filter(e=>e.type==='wireguard');
 const sel=$('client-endpoint');const was=sel.value;sel.innerHTML=endpoints.map(e=>`<option ${e.writable&&e.writable!==true?'disabled':''}>${esc(e.tag)}</option>`).join('');if(was)sel.value=was;$('client-form').hidden=!endpoints.length;
 $('client-list').innerHTML=list.length?list.map(e=>`<div class="group-row"><b>${esc(e.tag)}</b><span class="badge">${esc(e.type)}</span><span class="note">${e.config_file?esc(e.config_file)+' · ':''}${e.clients.length} ${T('клиентов')}${typeof e.writable==='string'?`<br><span class="bad">${esc(e.writable)}</span>`:''}</span>${e.type==='wireguard'?'':`<button data-links="${esc(e.tag)}">${T('Ссылки')}</button>`}</div>`+e.clients.map(c=>`<div class="group-row"><span>${esc(c.name||'—')}</span><span class="note mono">${esc(c.public_key||'')} ${esc((c.addresses||[]).join(', '))}</span>${e.type==='wireguard'?`<button data-export="${esc(e.tag)}" data-name="${esc(c.name||c.public_key)}" ${c.name?'':'disabled'}>${T('Конфиг')}</button><button data-remove="${esc(e.tag)}" data-client="${esc(c.name||c.public_key)}">${T('Удалить')}</button>`:`<button data-links="${esc(e.tag)}" data-name="${esc(c.name)}">${T('Ссылка')}</button>`}</div>`).join('')).join(''):T('<div class="empty">Нет endpoint\'ов WireGuard и inbound\'ов vless, hysteria2, tuic.</div>');
 const box=$('client-list');
 for(const b of box.querySelectorAll('[data-export]'))b.onclick=()=>action(async()=>{const r=await api('clients/export',{tag:b.dataset.export,name:b.dataset.name});showClient(clientHtml(r)+T('<p class="note">Приватный ключ не хранится: подставьте ключ, выданный при добавлении.</p>'),r);});
 for(const b of box.querySelectorAll('[data-links]'))b.onclick=()=>action(async()=>{const r=await api('clients/export',{tag:b.dataset.links,name:b.dataset.name});showClient(linksHtml(r),r);});
 for(const b of box.querySelectorAll('[data-remove]'))b.onclick=()=>{if(!confirm(T`Удалить клиента ${b.dataset.client}?`))return;action(async()=>{const r=await api('clients/remove',{tag:b.dataset.remove,client:b.dataset.client});toast(T('Клиент удалён'));$('client-result').innerHTML=warningsHtml(r);$('client-result').hidden=!(r.warnings||[]).length;await renderClients();});};}
$('client-form').onsubmit=e=>{e.preventDefault();action(async()=>{const r=await api('clients/add',{tag:$('client-endpoint').value,name:$('client-name').value.trim()});showClient(clientHtml(r)+T('<p class="note">Сохраните конфигурацию сейчас: приватный ключ больше не будет показан.</p>'),r);$('client-name').value='';await renderClients();});};
