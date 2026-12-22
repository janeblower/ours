import { For, Show, createEffect, createSignal, onSettled } from 'solid-js';
import { T } from './i18n.js';
import { snap, draft, model, view, sourceMode, previewView, undoLog, demo, dirty, offline, canApply, action, api, toast, preview, apply, setDraft, editDraft, undoDraft, resetDraft, busy } from './store.js';
import { download } from './util.js';
import { mountGraph, renderGraph, updateGraphGroups, drawEdges, fitGraph, zoomGraph, maximizeGraph, graphMax, zoomLabel, selection, selectObject, openConfig } from './graph.js';
import { Page } from './App.jsx';

// The cursor on a line and column of the draft, as an error names them.
export function gotoSource(line, column) {
  openConfig(true);
  const t = document.getElementById('source');
  const lines = t.value.split('\n'), at = lines.slice(0, line - 1).reduce((n, l) => n + l.length + 1, 0) + Math.min(column - 1, (lines[line - 1] || '').length);
  t.focus({ preventScroll: true });
  t.setSelectionRange(at, at);
  const height = parseFloat(getComputedStyle(t).lineHeight) || 18;
  t.scrollTop = Math.max(0, (line - 1) * height - t.clientHeight / 3);
  t.scrollIntoView({ block: 'nearest' });
}

// An error with a position, as text with a link to that place in the editor.
export function ErrorText(props) {
  const e = () => props.error;
  return (
    <Show when={e()?.line} fallback={typeof e() === 'string' ? e() : e()?.message}>
      {T('Ошибка в конфиге,')} <button type="button" class="link" data-line={e().line} data-column={e().column} onClick={() => gotoSource(e().line, e().column)}>{T('строка')} {e().line}{T(', столбец')} {e().column}</button>: {e().detail}
    </Show>
  );
}

function Legend(props) {
  return (
    <div class="legend" role="note" tabindex="-1" onKeyDown={e => { if (e.key === 'Escape') { e.preventDefault(); props.close(); } }}>
      <p>{T('Вход → правила → выход. Правила проверяются сверху вниз, первое совпадение выбирает выход; ↓ — действие не завершает обработку.')}</p>
      <p>{T('Группы: сплошная стрелка — выбранный участник, пунктир — кандидаты.')}</p>
      <p>{T('Фон перемещается мышью и стрелками; колесо и щипок — масштаб. Порядок правил меняется перетаскиванием номера или кнопками «Выше» и «Ниже» в карточке правила.')}</p>
    </div>
  );
}

function GraphView() {
  const [legend, setLegend] = createSignal(false);
  onSettled(() => { mountGraph(); renderGraph(); });
  createEffect(() => model.get(), () => renderGraph());
  createEffect(() => snap.get(), () => updateGraphGroups());
  createEffect(() => [view.get(), sourceMode.get()], ([v, s]) => { if (v === 'config' && !s) requestAnimationFrame(drawEdges); });
  return (
    <div id="graph-view" class={{ max: graphMax.get() }} hidden={sourceMode.get()}>
      <div class="graphwrap">
        <div id="graph" class="graph" tabindex="0" role="region" aria-label={T('Поле графа конфигурации. Стрелки клавиатуры перемещают поле.')} />
        <div class="zoom">
          <button type="button" id="graph-zoom-out" aria-label={T('Уменьшить граф')} onClick={() => zoomGraph(1 / 1.2)}>−</button>
          <output id="graph-zoom-label" aria-live="polite">{zoomLabel.get()}</output>
          <button type="button" id="graph-zoom-in" aria-label={T('Увеличить граф')} onClick={() => zoomGraph(1.2)}>+</button>
          <button type="button" id="graph-fit" onClick={fitGraph}>{T('Вписать')}</button>
          <button type="button" id="graph-max" aria-pressed={String(graphMax.get())} title={graphMax.get() ? T('Свернуть') : T('Развернуть')} aria-label={graphMax.get() ? T('Свернуть') : T('Развернуть')} onClick={() => maximizeGraph(!graphMax.v)}>{graphMax.get() ? '⤡' : '⤢'}</button>
          <button type="button" id="graph-legend" aria-expanded={String(legend())} title={T('Обозначения и управление')} aria-label={T('Обозначения и управление')} onClick={() => setLegend(!legend())}
            onKeyDown={e => { if (e.key === 'Escape' && legend()) { e.preventDefault(); setLegend(false); } }}>?</button>
        </div>
        <Show when={legend()}><Legend close={() => { setLegend(false); document.getElementById('graph-legend')?.focus(); }} /></Show>
      </div>
      <ObjectEditor />
    </div>
  );
}

// An error of the edit stands by the form it came from; its position is in the whole draft.
function ObjectEditor() {
  const [error, setError] = createSignal(null);
  let text;
  const submit = e => {
    e.preventDefault();
    setError(null);
    const found = selection.v.found;
    action(async () => {
      let result;
      try { result = await api('edit', { source: draft.v, id: found.id, text: text.value }); }
      catch (e) { setError(e); e.shown = true; throw e; }
      setDraft(result.source);
      toast(T('Объект обновлён в черновике'));
      await preview();
    });
  };
  return (
    <Show when={selection.get()}>{sel => {
      const node = () => sel().node;
      const deps = () => node().kind === 'rule' ? node().dependencies.filter(d => d.startsWith('rule-set[')) : [];
      return (
        <div id="object-editor" class="card">
          <header>
            <h3 id="object-title" class="mono" tabindex="-1">{node().id}</h3>
            <span id="object-links" class="muted">
              {node().kind === 'rule' ? T('Условия → ') + node().action : node().kind === 'final' ? T('Маршрут по умолчанию') : node().kind === 'missing' ? T('Тег не найден в конфиге') : T('Зависит от: ') + (node().dependencies.join(', ') || T('нет'))}
              <For each={deps()}>{dep => <> <button type="button" class="link" onClick={() => selectObject(dep)}>{dep}</button></>}</For>
            </span>
            <span class="sp" />
            <button type="button" class="x" aria-label={T('Закрыть')} onClick={() => selection.set(null)}>✕</button>
          </header>
          <Show when={sel().found}>{found => (
            <form id="object-form" class="pad" onSubmit={submit}>
              <textarea id="object-source" ref={el => text = el} rows="9" spellcheck={false} readonly={demo()} aria-label={T('Объект YAML')} value={found().value} />
              <Show when={error()}>{e => <p id="object-error" class="bad" role="alert"><ErrorText error={e()} /></p>}</Show>
              <div class="actions"><button type="submit" class="primary" disabled={demo()}>{T('Обновить черновик')}</button></div>
            </form>
          )}</Show>
        </div>
      );
    }}</Show>
  );
}

// The editor does not wrap lines, so each number stands by its line.
function SourceView() {
  let lines;
  const count = () => draft.get().split('\n').length;
  return (
    <div id="source-view" hidden={!sourceMode.get()}>
      <div class="editor">
        <pre class="lines" aria-hidden="true" ref={el => lines = el}>{Array.from({ length: count() }, (_, i) => i + 1).join('\n')}</pre>
        <textarea id="source" aria-label={T('Конфигурация YAML')} spellcheck={false} wrap="off" readonly={demo()}
          value={draft.get()} onInput={e => editDraft(e.currentTarget.value)} onScroll={e => { lines.scrollTop = e.currentTarget.scrollTop; }} />
      </div>
    </div>
  );
}

const CHANGES = { added: T('добавлен'), removed: T('удалён'), updated: T('изменён'), dependency: T('изменились зависимости') };
const PLAN_ACTIONS = { keep: T('сохранить'), close: T('закрыть'), 'close TCP': T('закрыть (TCP)'), 'reroute UDP': T('перенаправить (UDP)') };
function PreviewResult() {
  return (
    <Show when={previewView.get()}>{p => (
      <div id="preview-result" class="card pad" aria-live="polite">
        <Show when={!p().pending} fallback={<p class="muted">{T('Проверка конфигурации…')}</p>}>
          <Show when={p().result} fallback={<p class="bad"><ErrorText error={p().error} /></p>}>{r => (
            <>
              <h3>{r().changes.length ? T('Изменения компонентов') : T('Компоненты не требуют пересборки')}</h3>
              <Show when={r().changes.length}><ul><For each={r().changes}>{c => <li><b>{c.id}</b> — {CHANGES[c.change] || c.change}{c.causes?.length ? ': ' + c.causes.join(', ') : ''}</li>}</For></ul></Show>
              <p>{T('Соединения сейчас:')} <b>{r().impact.kept} {T('сохранить')}</b> · <b>{r().impact.closed} {T('закрыть')}</b> · <b>{r().impact.moved} {T('перенаправить UDP')}</b> <span class="muted">· {T('без изменений:')} {r().kept}</span></p>
              <Show when={r().impact.examples.length}><details><summary>{T('Соединения в плане (до 128)')}</summary><ul><For each={r().impact.examples}>{c => <li>#{c.id} → {PLAN_ACTIONS[c.action] || c.action}</li>}</For></ul></details></Show>
            </>
          )}</Show>
        </Show>
      </div>
    )}</Show>
  );
}

function DraftBar() {
  const unsaved = () => snap.get().can_save && !snap.get().saved;
  return (
    <Show when={!demo() && (dirty() || unsaved())}>
      <div class="drafted" id="draft-bar">
        <span class={['dot', dirty() ? 'warn' : 'muted']} />
        <b>{dirty() ? T('Черновик отличается от активной конфигурации') : T('Активная версия отличается от файла')}</b>
        <span class="sp" />
        <Show when={dirty()}>
          <button type="button" id="preview" disabled={busy.get() || offline()} onClick={() => action(preview)}>{T('Показать изменения')}</button>
          <button type="button" id="apply" class="primary" disabled={!canApply() || offline()} title={canApply() ? '' : T('Сначала проверьте текущую версию черновика')}
            onClick={() => action(async () => { const r = await apply(); toast(T`Применено · ${r.closed} закрыто · ${r.kept} сохранено`); })}>{T('Применить')}</button>
        </Show>
        <Show when={unsaved()}>
          <button type="button" id="save" disabled={offline()} onClick={() => action(async () => { await api('save', {}); toast(T('Активный конфиг сохранён в исходный файл')); })}>{T('Сохранить в файл')}</button>
        </Show>
      </div>
    </Show>
  );
}

function rollback() {
  if (busy.v) return;
  const note = dirty() ? T(' Неприменённый черновик сохранится.') : '';
  if (!confirm(T('Вернуть процесс к предыдущей версии? Некоторые соединения могут закрыться.') + note)) return;
  action(async () => { await api('rollback', {}); toast(T('Предыдущая версия восстановлена в процессе')); });
}

export function Config() {
  const showGraph = () => { openConfig(false); if (draft.v !== snap.v?.source) action(preview); };
  const top = (
    <>
      <div class="seg" role="group" aria-label={T('Вид')}>
        <button type="button" id="show-graph" class={{ on: !sourceMode.get() }} aria-pressed={String(!sourceMode.get())} onClick={showGraph}>{T('Граф')}</button>
        <button type="button" id="show-source" class={{ on: sourceMode.get() }} aria-pressed={String(sourceMode.get())} onClick={() => openConfig(true)}>YAML</button>
      </div>
      <Show when={dirty()}><span id="dirty" class="status warn">{T('Черновик')}</span></Show>
      <button type="button" id="undo-draft" class="ghost" disabled={!undoLog.get().length || demo()} onClick={undoDraft}>↶ {T('Отменить правку')}</button>
      <button type="button" id="reset-draft" class="ghost" disabled={!dirty() || demo()} onClick={resetDraft}>{T('Сбросить черновик')}</button>
      <span class="sp" />
      <button type="button" id="download" class="ghost" title={snap.get()?.can_save ? '' : T('Конфиг объединён из нескольких файлов или stdin: применение действует до перезапуска')} onClick={() => download(draft.v, 'config.yaml')}>{T('Скачать')}</button>
      <button type="button" id="rollback" class="ghost" disabled={demo() || offline() || !snap.get()?.can_rollback} onClick={rollback}>{T('Вернуть предыдущую')}</button>
    </>
  );
  return (
    <Page name="config" class="wide" top={top}>
      <GraphView />
      <SourceView />
      <DraftBar />
      <PreviewResult />
    </Page>
  );
}
