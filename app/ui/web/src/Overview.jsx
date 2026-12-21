import { For, Show, createSignal } from 'solid-js';
import { T, LANG, counted } from './i18n.js';
import { snap, demo, action, api, toast } from './store.js';
import { bytes, duration } from './util.js';
import { GROUP_TYPES } from './graph.js';
import { Page, PauseButton, DemoChip } from './App.jsx';

const REJECT_METHODS = { drop: T('без ответа'), reply: T('с ответом') };
function decisionText(r) {
  switch (r.decision) {
    case 'outbound': return T('выход ') + r.outbound;
    case 'default': return T('по умолчанию (route.final) → ') + r.outbound;
    case 'reject': return T('отклонить') + (REJECT_METHODS[r.method] ? ' ' + REJECT_METHODS[r.method] : '');
    case 'hijack-dns': return T('перехват DNS');
    default: return r.decision;
  }
}

export function TraceList(props) {
  return (
    <Show when={props.trace.length} fallback={<p class="muted">{T('Правила не проверялись или трассировка недоступна.')}</p>}>
      <ol class="trace">
        <For each={props.trace}>{t => (
          <li class={t.matched ? 'hit' : 'miss'}>
            <i>{t.index}</i>
            <span><b>{t.rule || T('Любое соединение')}</b> <span class="pill">{t.action}</span><span class="sub">{t.matched ? T('совпало') : T('не совпало')}{t.why ? ' · ' + t.why : ''}</span></span>
          </li>
        )}</For>
      </ol>
    </Show>
  );
}

function Stats() {
  const s = () => snap.get();
  const cfg = () => s().config;
  const outbounds = () => cfg().outbounds || [];
  const groups = () => outbounds().filter(o => GROUP_TYPES.includes(o.type)).length;
  const rate = key => s()[key] || 0;
  const inbounds = () => (cfg().inbounds || []).map((v, i) => v.tag || i).join(', ');
  return (
    <div id="summary" class="stats">
      <div class="stat"><div class="k">{T('Соединения')}</div><div class="v">{s().total_live}<small>/ {s().shown}</small></div><div class="s">{T('активные / в истории')}</div></div>
      <div class="stat"><div class="k">{T('Трафик')}</div><div class="v">{bytes(rate('down_rate')).split(' ')[0]}<small>{bytes(rate('down_rate')).split(' ')[1]}/s ↓</small></div><div class="s">↑ {bytes(rate('up_rate'))}/s</div></div>
      <div class="stat"><div class="k">{T('Входы')}</div><div class="v">{(cfg().inbounds || []).length}</div><div class="s ell">{inbounds() || T('не настроены')}</div></div>
      <div class="stat"><div class="k">{T('Выходы')}</div><div class="v">{outbounds().length - groups()}<Show when={groups()}><small>+ {counted(groups(), T('группа'), T('группы'), T('групп'))}</small></Show></div><div class="s ell">{T('по умолчанию — ') + (cfg().route?.final || outbounds()[0]?.tag || 'direct')}</div></div>
      <div class="stat"><div class="k">{T('Правила')}</div><div class="v">{(cfg().route?.rules || []).length}</div><div class="s">{counted((cfg().route?.rule_set || []).length, 'rule-set', 'rule-set', 'rule-set')}</div></div>
    </div>
  );
}

function Health() {
  const issues = () => snap.get().graph.reduce((n, c) => n + c.unresolved.length, 0);
  return (
    <Show when={issues() || snap.get().omitted}>
      <div id="health" class="alert warn">{issues() ? T`Неразрешённых ссылок: ${issues()}` : T`Диагностика заполнена: ${snap.get().omitted} соединений пропущено; проксирование продолжается`}</div>
    </Show>
  );
}

function Groups() {
  const probe = g => action(async () => { await api('probe', { group: g.tag }); toast(T('Проверка завершена')); });
  const select = (g, member) => action(async () => { await api('select', { group: g.tag, member }); toast(T('Выбор группы изменён')); });
  const delay = (g, tag) => g.delays.find(d => d.tag === tag);
  return (
    <div class="card" id="groups">
      <header><h3>{T('Группы выходов')}</h3></header>
      <Show when={snap.get().groups.length} fallback={<p class="empty">{T('Групп нет. Добавьте группу в конфиг.')}</p>}>
        <div class="scroll">
          <table aria-label={T('Группы выходов')}>
            <thead><tr><th scope="col">{T('Группа')}</th><th scope="col">{T('Тип')}</th><th scope="col">{T('Выход')}</th><th scope="col">{T('Участники')}</th><th /></tr></thead>
            <tbody>
              <For each={snap.get().groups} keyed={g => g.tag}>{g => (
                <tr>
                  <td><b>{g().tag}</b></td>
                  <td><span class="tag">{g().kind}</span></td>
                  <td>
                    <Show when={g().kind === 'manual'} fallback={<span class={{ muted: !g().tcp }}>{g().tcp === g().udp ? g().tcp || '—' : `TCP ${g().tcp || '—'} · UDP ${g().udp || '—'}`}</span>}>
                      <select data-group={g().tag} aria-label={T('Участник группы ') + g().tag} disabled={demo()} value={g().tcp} onChange={e => select(g(), e.currentTarget.value)}>
                        <For each={g().members}>{m => <option value={m} selected={m === g().tcp}>{m}</option>}</For>
                      </select>
                      <Show when={g().udp !== g().tcp}><span class="sub">UDP {g().udp || '—'}</span></Show>
                    </Show>
                  </td>
                  <td>
                    <div class="lat">
                      <For each={g().members}>{m => {
                        const d = () => delay(g(), m);
                        return <span class={{ cur: m === g().tcp || m === g().udp, err: d()?.ms === null }}>{m}{d() ? ' ' + (d().ms === null ? T('ошибка') : d().ms + T(' мс')) : ''}</span>;
                      }}</For>
                    </div>
                  </td>
                  <td class="r"><Show when={g().kind !== 'manual'}><button type="button" data-probe={g().tag} disabled={demo()} onClick={() => probe(g())}>{T('Проверить')}</button></Show></td>
                </tr>
              )}</For>
            </tbody>
          </table>
        </div>
      </Show>
    </div>
  );
}

// A WireGuard session lives 180 s (REJECT_AFTER_TIME); an older handshake leaves none.
const SESSION_MS = 180e3;
function Tunnels() {
  const rows = () => (snap.get().outbounds || []).flatMap(o => (o.status.peers || []).map(p => ({ o, p })));
  const age = p => snap.get().now_ms - p.handshake_ms;
  const state = p => p.handshake_ms == null ? ['bad', T('нет рукопожатия')] : age(p) < SESSION_MS ? ['ok', T('подключён')] : ['bad', T('нет связи')];
  return (
    <Show when={rows().length}>
      <div class="card" id="tunnels">
        <header><h3>{T('Туннели')}</h3></header>
        <div class="scroll">
          <table aria-label={T('Туннели')}>
            <thead><tr><th scope="col">{T('Выход')}</th><th scope="col">{T('Пир')}</th><th scope="col">{T('Состояние')}</th><th scope="col">{T('Рукопожатие')}</th><th scope="col" class="r">↑</th><th scope="col" class="r">↓</th></tr></thead>
            <tbody>
              <For each={rows()}>{({ o, p }) => (
                <tr data-tunnel={o.tag}>
                  <td><b>{o.tag}</b><span class="sub">{o.status.mode} · {o.status.interface} · MTU {o.status.mtu}</span></td>
                  <td><span class="mono">{p.endpoint || '—'}</span><span class="sub mono" title={p.public_key}>{p.public_key.slice(0, 8)}…</span></td>
                  <td><span class={'tag ' + state(p)[0]}>{state(p)[1]}</span></td>
                  <td>{p.handshake_ms == null ? '—' : duration(age(p)) + T(' назад')}</td>
                  <td class="r">{bytes(p.tx_rate)}/s<span class="sub">{bytes(p.tx)}</span></td>
                  <td class="r">{bytes(p.rx_rate)}/s<span class="sub">{bytes(p.rx)}</span></td>
                </tr>
              )}</For>
            </tbody>
          </table>
        </div>
      </div>
    </Show>
  );
}

function RouteCheck() {
  const [result, setResult] = createSignal(null);
  let form;
  const submit = e => {
    e.preventDefault();
    const f = new FormData(form);
    action(async () => setResult(await api('route', { inbound: f.get('inbound'), destination: f.get('destination'), network: f.get('network'), protocol: f.get('protocol') })));
  };
  return (
    <form id="route-form" class="card" ref={el => form = el} onSubmit={submit}>
      <header><h3>{T('Проверка маршрута')}</h3><span class="sp" /><span class="hint" tabindex="0" title={T('Симуляция на активных правилах. DNS-запросы и определение протокола не выполняются; исходные данные задаются явно.')}>?</span></header>
      <div class="pad">
        <div class="fields">
          <label class="wide">{T('Назначение')}<input id="destination" name="destination" placeholder="example.org:443" required /></label>
          <label>{T('Вход')}<select id="route-inbound" name="inbound" required><For each={snap.get().config.inbounds || []}>{(v, i) => <option value={v.tag || String(i())}>{v.tag || String(i())}</option>}</For></select></label>
          <label>{T('Сеть')}<select id="network" name="network"><option>tcp</option><option>udp</option></select></label>
          <label>{T('Протокол')}<select id="protocol" name="protocol"><option value="">{T('Не задан')}</option><option>tls</option><option>http</option><option>dns</option><option>quic</option></select></label>
        </div>
        <div class="actions"><button type="submit" class="primary">{T('Проверить')}</button></div>
        <div id="route-result" aria-live="polite">
          <Show when={result()}>{r => (
            <div class="result">
              <b>{r().destination}: {decisionText(r())}</b>
              <details><summary>{counted(r().trace.length, T('правило проверено'), T('правила проверено'), T('правил проверено'))}</summary><TraceList trace={r().trace} /></details>
            </div>
          )}</Show>
        </div>
      </div>
    </form>
  );
}

// Servers of a subscription are its outbounds `<name>/<server>`; a failed download keeps them.
function Subscriptions() {
  const subs = () => snap.get().subscriptions || [];
  const when = s => s.updated ? new Date(s.updated * 1000).toLocaleString(LANG) : T('не загружалась');
  const traffic = u => u ? `${bytes((u.upload || 0) + (u.download || 0))}${u.total ? ' / ' + bytes(u.total) : ''}${u.expire ? T(' · до ') + new Date(u.expire * 1000).toLocaleDateString(LANG) : ''}` : '';
  const update = name => action(async () => {
    const r = await api('subscriptions/update', name ? { name } : {});
    toast(name ? T('Обновление запущено') : T('Обновление запущено: ') + r.started.join(', '));
  });
  return (
    <Show when={subs().length}>
      <div class="card" id="subscriptions-block">
        <header><h3>{T('Подписки')}</h3><span class="sp" /><button type="button" id="update-subscriptions" disabled={demo()} onClick={() => update()}>{T('Обновить все')}</button></header>
        <div class="scroll" id="subscriptions">
          <table aria-label={T('Подписки')}>
            <tbody>
              <For each={subs()} keyed={s => s.name}>{s => {
                const skipped = () => [...s().skipped, ...s().dropped];
                return (
                  <tr>
                    <td><b>{s().name}</b></td>
                    <td><span class="tag">{s().source === 'file' ? T('файл') : 'URL'}</span></td>
                    <td class="mono muted ell">{s().location}</td>
                    <td>{counted(s().servers.length, T('сервер'), T('сервера'), T('серверов'))}<Show when={s().format}><span class="sub">{s().format}</span></Show></td>
                    <td>
                      <Show when={s().error} fallback={<span class="muted">{when(s())}</span>}><span class="bad">{s().error}</span></Show>
                      <Show when={skipped().length}><details><summary>{T('Пропущено:')} {skipped().length}</summary><ul><For each={skipped()}>{x => <li>{x.name}: {x.reason}</li>}</For></ul></details></Show>
                    </td>
                    <td class="muted">{traffic(s().userinfo)}</td>
                    <td class="r"><button type="button" data-subscription={s().name} disabled={demo()} onClick={() => update(s().name)}>{T('Обновить')}</button></td>
                  </tr>
                );
              }}</For>
            </tbody>
          </table>
        </div>
      </div>
    </Show>
  );
}

export function Overview() {
  return (
    <Page name="overview" top={<><DemoChip /><span class="sp" /><PauseButton /></>}>
      <Health />
      <Stats />
      <Tunnels />
      <div class="grid2">
        <Groups />
        <RouteCheck />
      </div>
      <Subscriptions />
    </Page>
  );
}
