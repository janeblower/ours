import { For, Show, createEffect, createSignal } from 'solid-js';
import { T } from './i18n.js';
import { view, action, api, toast, failure } from './store.js';
import { copy } from './util.js';
import { Page } from './App.jsx';

const FORMATS = { wg: 'WireGuard (.conf)', awg: 'AmneziaWG (.conf)', 'sing-box': 'sing-box (endpoint)', xray: 'Xray (outbound)' };

function Copy(props) {
  return <button type="button" class="small" onClick={e => { e.preventDefault(); copy(props.text); toast(T('Скопировано')); }}>{T('Копировать')}</button>;
}
const Warnings = props => <For each={props.r.warnings || []}>{w => <p class="bad">{w}</p>}</For>;

// A client's configuration (QR, formats) or an inbound's links; the private key is shown once.
function Result(props) {
  const r = () => props.r;
  return (
    <div id="client-result" class="card" aria-live="polite">
      <header><h3>{r().links ? T('Ссылки') : r().name || T('Клиент')}</h3><Show when={r().public_key}><span class="mono muted ell">{r().public_key}</span></Show><span class="sp" /><button type="button" class="x" aria-label={T('Закрыть')} onClick={props.onClose}>✕</button></header>
      <div class="pad">
        <Warnings r={r()} />
        <Show when={r().links} fallback={
          <>
            <Show when={r().formats?.qr}><div class="qr" innerHTML={r().formats.qr} /></Show>
            <For each={Object.entries(FORMATS)}>{([k, title]) => (
              <Show when={r().formats?.[k]} fallback={<Show when={r().unavailable?.[k]}><p class="muted">{title}: {r().unavailable[k]}</p></Show>}>
                <details open={k === (r().formats.wg ? 'wg' : 'awg')}><summary>{title} <Copy text={r().formats[k]} /></summary><pre class="mono">{r().formats[k]}</pre></details>
              </Show>
            )}</For>
            <Show when={props.note}><p class="muted">{props.note}</p></Show>
          </>
        }>
          <For each={r().links}>{l => <details><summary><b>{l.name}</b> <Copy text={l.link} /></summary><div class="qr" innerHTML={l.qr} /><pre class="mono">{l.link}</pre></details>}</For>
          <details><summary>{T('Подписка (base64)')} <Copy text={r().subscription} /></summary><pre class="mono">{r().subscription}</pre></details>
        </Show>
      </div>
    </div>
  );
}

function Endpoint(props) {
  const e = () => props.e;
  const wg = () => e().type === 'wireguard';
  let name;
  const add = ev => {
    ev.preventDefault();
    action(async () => {
      const r = await api('clients/add', { tag: e().tag, name: name.value.trim() });
      props.show(r, T('Сохраните конфигурацию сейчас: приватный ключ больше не будет показан.'));
      name.value = '';
      await props.reload();
    });
  };
  const exp = client => action(async () => props.show(await api('clients/export', { tag: e().tag, name: client }), wg() ? T('Приватный ключ не хранится: подставьте ключ, выданный при добавлении.') : ''));
  const remove = client => {
    if (!confirm(T`Удалить клиента ${client}?`)) return;
    action(async () => {
      const r = await api('clients/remove', { tag: e().tag, client });
      toast(T('Клиент удалён'));
      props.show((r.warnings || []).length ? r : null);
      await props.reload();
    });
  };
  return (
    <div class="card" data-endpoint={e().tag}>
      <header>
        <h3>{e().tag}</h3><span class="tag">{e().type}</span>
        <span class="muted ell">{e().config_file ? e().config_file + ' · ' : ''}{e().clients.length} {T('клиентов')}</span>
        <span class="sp" />
        <Show when={wg()} fallback={<button type="button" data-links={e().tag} onClick={() => exp()}>{T('Все ссылки')}</button>}>
          <form class="inline" onSubmit={add}>
            <input ref={el => name = el} name="name" placeholder={T('Имя клиента')} aria-label={T('Имя клиента')} autocomplete="off" disabled={typeof e().writable === 'string'} />
            <button type="submit" class="primary" disabled={typeof e().writable === 'string'}>{T('Добавить')}</button>
          </form>
        </Show>
      </header>
      <Show when={typeof e().writable === 'string'}><p class="pad bad">{e().writable}</p></Show>
      <Show when={e().clients.length}>
        <div class="scroll">
          <table aria-label={T('Клиенты')}><tbody>
            <For each={e().clients}>{c => (
              <tr>
                <td><b>{c.name || '—'}</b></td>
                <td class="mono muted">{(c.addresses || []).join(', ')}</td>
                <td class="mono muted ell">{c.public_key || ''}</td>
                <td class="r">
                  <Show when={wg()} fallback={<button type="button" data-links={e().tag} data-name={c.name} onClick={() => exp(c.name)}>{T('Ссылка')}</button>}>
                    <button type="button" data-export={e().tag} disabled={!c.name} onClick={() => exp(c.name || c.public_key)}>{T('Конфиг и QR')}</button>
                    <button type="button" class="ghost danger" data-remove={e().tag} data-client={c.name || c.public_key} onClick={() => remove(c.name || c.public_key)}>{T('Удалить')}</button>
                  </Show>
                </td>
              </tr>
            )}</For>
          </tbody></table>
        </div>
      </Show>
    </div>
  );
}

export function Clients() {
  const [list, setList] = createSignal(null);
  const [result, setResult] = createSignal(null);
  const reload = async () => setList(await api('clients'));
  createEffect(() => view.get(), v => { if (v === 'clients') reload().catch(failure); });
  const show = (r, note) => setResult(r ? { r, note } : null);
  return (
    <Page name="clients">
      <Show when={result()}>{x => <Result r={x().r} note={x().note} onClose={() => setResult(null)} />}</Show>
      <Show when={list()} fallback={<p class="muted">{T('Загрузка…')}</p>}>
        <div id="client-list" class="stack">
          <For each={list()} fallback={<p class="empty card pad">{T('Нет endpoint\'ов WireGuard и inbound\'ов vless, hysteria2, tuic.')}</p>}>{e => <Endpoint e={e} show={show} reload={reload} />}</For>
        </div>
      </Show>
    </Page>
  );
}
