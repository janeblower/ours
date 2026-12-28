import { For, Show, createEffect, createSignal, onSettled } from "solid-js";
import { T } from "./i18n.js";
import {
  snap,
  draft,
  model,
  view,
  sourceMode,
  demo,
  api,
  run,
  toast,
  preview,
  previewed,
  previewView,
  setDraft,
  syncDraft,
} from "./store.js";
import * as nav from "./nav.js";
import { visible } from "./util.js";
import {
  mountGraph,
  renderGraph,
  updateGraphGroups,
  drawEdges,
  fitGraph,
  zoomGraph,
  maximizeGraph,
  graphMax,
  graphView,
  zoomLabel,
  selection,
  openConfig,
  openObject,
  form,
  search,
  searchGraph,
  stepSearch,
  pickObject,
  editObject,
  configObject,
  copyLink,
  ruleNumbers,
  showForm,
} from "./graph.js";
import { ErrorText, gotoSource } from "./Config.jsx";
import { Act, ErrorExtras, Empty, locked } from "./ui/kit.jsx";
import { openAdd } from "./Add.jsx";
import { pathKeys } from "./yaml-edit.js";
import { YamlInk } from "./ui/yaml.jsx";

// The object in the form has an address: `#/config/groups.main`; the YAML is `#/config/yaml`.
nav.place("config", {
  read: () => ({ sub: sourceMode.v ? "yaml" : selection.v ? selection.v.found?.path || selection.v.node.id : "" }),
  write: ({ sub }) => {
    if (sub === "yaml") {
      openConfig(true);
      return;
    }
    const show = () => {
      if (!sub) {
        openConfig(false);
        pickObject(null);
        return;
      }
      const id = Object.entries(model.v?.objects || {}).find(([, o]) => o.path === sub)?.[0] || sub;
      openObject(id.replace(/^endpoint\[/, "outbound["));
    };
    show();
    // After a reload the draft is there and the graph has not read it yet: the object may be only in it.
    if (snap.v && draft.v !== snap.v.source && !previewView.v)
      run(null, preview).then(() => {
        if (sub && !selection.v && view.v === "config" && !sourceMode.v) show();
      });
  },
});
export { openObject };

function Legend(props) {
  return (
    <div
      class="legend"
      role="note"
      tabindex="-1"
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.preventDefault();
          props.close();
        }
      }}
    >
      <p>
        {T(
          "Вход → правила → выход. Правила проверяются сверху вниз, первое совпадение выбирает выход; ↓ — действие не завершает обработку.",
        )}
      </p>
      <p>
        {T(
          "Группы: сплошная стрелка — выбранный участник, пунктир — кандидаты. Точки — цепочка detour: выход соединяется с сервером через другой выход.",
        )}
      </p>
      <p>
        {T("Номер правила — его место в YAML. Строки «из dns.listen» программа добавляет сама: в файле их нет, переставить их нельзя.")}
      </p>
      <p>
        {T(
          "Колесо и два пальца на тачпаде сдвигают граф, Ctrl+колесо и щипок меняют масштаб. Тянуть можно за фон и за карточки, стрелки сдвигают поле в фокусе. Порядок правил меняется перетаскиванием номера или кнопками «Выше» и «Ниже» в карточке правила.",
        )}
      </p>
    </div>
  );
}

function Search() {
  let input, timer;
  const found = () =>
    search.get().text ? (search.get().hits.length ? T`${search.get().at + 1} из ${search.get().hits.length}` : T("Ничего не найдено")) : "";
  const look = () => {
    clearTimeout(timer);
    timer = null;
    searchGraph(input.value);
  };
  const step = (by) => {
    if (timer) look();
    else stepSearch(by);
  };
  const clear = () => {
    input.value = "";
    look();
  };
  return (
    <div class="graph-tools">
      <input
        type="search"
        id="graph-search"
        data-search
        ref={(el) => (input = el)}
        autocomplete="off"
        spellcheck={false}
        aria-label={T("Поиск по графу")}
        placeholder={T("Имя, домен, адрес")}
        title={T("/ — перейти сюда, Enter — следующее, Shift+Enter — предыдущее, Esc — очистить")}
        onInput={() => {
          clearTimeout(timer);
          timer = setTimeout(look, 120);
        }}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            step(e.shiftKey ? -1 : 1);
          }
          if (e.key === "Escape" && input.value) {
            e.preventDefault();
            clear();
          }
        }}
      />
      <output id="graph-found" for="graph-search">
        {found()}
      </output>
      <Show when={search.get().hits.length > 1}>
        <button type="button" class="ghost" id="graph-prev" aria-label={T("Предыдущее совпадение")} onClick={() => step(-1)}>
          ↑
        </button>
        <button type="button" class="ghost" id="graph-next" aria-label={T("Следующее совпадение")} onClick={() => step(1)}>
          ↓
        </button>
      </Show>
    </div>
  );
}

const NO_RULES = T("Правил нет: всё идёт в один выход. Добавьте сервер и правило, какие сайты через него открывать.");
function Start() {
  const nothing = () => {
    const m = model.get();
    return m && !m.graph.length;
  };
  const plain = () => {
    const m = model.get();
    return m && !(m.config?.route?.rules || []).length;
  };
  return (
    <Show when={!demo() && plain()}>
      <Empty why={nothing() ? T("Конфиг пуст. Начните со входа, к которому подключаются устройства.") : NO_RULES}>
        <Show
          when={nothing()}
          fallback={
            <>
              <button type="button" onClick={() => openAdd("outbound")}>
                {T("Добавить сервер")}
              </button>
              <button type="button" onClick={() => openAdd("rule")}>
                {T("Добавить правило")}
              </button>
            </>
          }
        >
          <button type="button" onClick={() => openAdd("inbound")}>
            {T("Добавить вход")}
          </button>
        </Show>
      </Empty>
    </Show>
  );
}

export function GraphView() {
  const [legend, setLegend] = createSignal(false);
  onSettled(mountGraph);
  createEffect(
    () => model.get(),
    () => renderGraph(graphView.manualZoom || graphView.moved),
  );
  createEffect(
    () => snap.get(),
    () => updateGraphGroups(),
  );
  createEffect(
    () => [view.get(), sourceMode.get()],
    ([v, s]) => {
      if (v === "config" && !s)
        requestAnimationFrame(() => {
          if (graphView.stale) drawEdges();
        });
    },
  );
  return (
    <div id="graph-view" class={{ max: graphMax.get(), "with-form": !!selection.get() }} hidden={sourceMode.get()}>
      <Search />
      <Start />
      <div class="graphwrap">
        <div
          id="graph"
          class="graph"
          tabindex="0"
          role="region"
          aria-label={T("Поле графа конфигурации. Стрелки клавиатуры перемещают поле.")}
        >
          <div class="graph-world" id="graph-world" />
        </div>
        <div class="gpop" id="gpop" role="group" aria-label={T("Карточка объекта")} hidden />
        <div class="zoom">
          <button type="button" id="graph-zoom-out" aria-label={T("Уменьшить граф")} onClick={() => zoomGraph(1 / 1.2)}>
            −
          </button>
          <output id="graph-zoom-label" aria-live="polite">
            {zoomLabel.get()}
          </output>
          <button type="button" id="graph-zoom-in" aria-label={T("Увеличить граф")} onClick={() => zoomGraph(1.2)}>
            +
          </button>
          <button type="button" id="graph-fit" title={T("Показать граф целиком")} onClick={() => fitGraph(true)}>
            {T("Вписать")}
          </button>
          <button
            type="button"
            id="graph-max"
            aria-pressed={String(graphMax.get())}
            title={graphMax.get() ? T("Свернуть") : T("Развернуть")}
            aria-label={graphMax.get() ? T("Свернуть") : T("Развернуть")}
            onClick={() => maximizeGraph(!graphMax.v)}
          >
            {graphMax.get() ? "⤡" : "⤢"}
          </button>
          <button
            type="button"
            id="graph-legend"
            aria-expanded={String(legend())}
            title={T("Обозначения и управление")}
            aria-label={T("Обозначения и управление")}
            onClick={() => setLegend(!legend())}
            onKeyDown={(e) => {
              if (e.key === "Escape" && legend()) {
                e.preventDefault();
                setLegend(false);
              }
            }}
          >
            ?
          </button>
        </div>
        <Show when={legend()}>
          <Legend
            close={() => {
              setLegend(false);
              document.getElementById("graph-legend")?.focus();
            }}
          />
        </Show>
      </div>
      <ObjectEditor />
    </div>
  );
}

// An error of the edit stands by the form it came from; its position is in the whole draft.
function ObjectEditor() {
  const [error, setError] = createSignal(null);
  createEffect(
    () => form.get().id,
    () => {
      setError(null);
    },
  );
  const submit = (e) => {
    e.preventDefault();
    setError(null);
    const { text, base } = form.v;
    if (text.trim() === base.trim()) {
      toast(T("Изменений нет"));
      return;
    }
    run(e.submitter, async () => {
      let result;
      try {
        // What the draft has now is known from its last check.
        if (draft.v !== snap.v.source && previewed.v?.source !== draft.v) await preview();
        const now = configObject(model.v.objects, selection.v.found.id);
        if (now?.value.trim() !== base.trim())
          throw Error(
            T("Этот объект в черновике изменился или пропал, пока вы правили. Текст формы цел: скопируйте его и откройте объект заново."),
          );
        result = await api("edit", { source: draft.v, id: now.id, text });
      } catch (e) {
        setError(e);
        e.shown = true;
        throw e;
      }
      // What was typed while the answer was on its way stays in the form.
      form.set({ ...form.v, base: text });
      setDraft(result.source);
      toast(T("Объект обновлён в черновике"));
      await syncDraft();
    }).then(() => requestAnimationFrame(showForm));
  };
  // The draft does not hold the text that failed, so a mistake in it is shown in the form.
  const toForm = async (e) => {
    const keys = pathKeys(selection.v.found.path),
      area = document.getElementById("object-source");
    const at = await api("locate", { source: draft.v, path: keys }).catch(() => null);
    if (!at || !area?.isConnected) return gotoSource(e.line, e.column);
    // A list item starts on the line it is found at; what a key holds, on the next one unless it fits beside the key.
    const mine = area.value.split("\n"),
      item = typeof keys.at(-1) === "number",
      beside = item || (mine.length === 1 && !/^[\w-]+:( |$)/.test(mine[0]));
    const i = e.line - at.line - (beside ? 0 : 1);
    if (i < -1 || i >= mine.length) return gotoSource(e.line, e.column);
    const line = Math.max(i, 0),
      indent = item ? at.column - 1 : /^ */.exec(draft.v.split("\n")[at.line] || "")[0].length;
    const pos =
      mine.slice(0, line).join("\n").length +
      (line ? 1 : 0) +
      (i < 0 || (beside && !item) ? 0 : Math.min(Math.max(e.column - 1 - indent, 0), mine[line].length));
    area.focus();
    area.setSelectionRange(pos, pos);
  };
  return (
    <Show when={selection.get()}>
      {(sel) => {
        const node = () => sel().node;
        const deps = () => (node().kind === "rule" ? node().dependencies.filter((d) => d.startsWith("rule-set[")) : []);
        const needs = () => (node().alone && node().needs?.length ? T(" · нужен: ") + node().needs.join(", ") : "");
        return (
          <div id="object-editor" class="card">
            <header>
              <h3 id="object-title" class="mono" tabindex="-1">
                {visible(sel().found?.path || node().tag || node().id)}
              </h3>
              <button
                type="button"
                class="x"
                aria-label={T("Закрыть")}
                onClick={() =>
                  pickObject(null, () => {
                    nav.moved();
                    document.getElementById("graph")?.focus({ preventScroll: true });
                  })
                }
              >
                ✕
              </button>
              <span id="object-links" class="muted">
                {node().kind === "rule"
                  ? ruleNumbers(node().section, node().index) + " · " + T("Условия → ") + node().action
                  : node().kind === "final"
                    ? T("Маршрут по умолчанию")
                    : node().kind === "missing"
                      ? T("Тег не найден в конфиге")
                      : T("Зависит от: ") + (visible((node().dependencies || []).join(", ")) || T("нет")) + needs()}
                <For each={deps()}>
                  {(dep) => (
                    <>
                      {" "}
                      <button type="button" class="link" onClick={() => editObject(dep, false)}>
                        {dep}
                      </button>
                    </>
                  )}
                </For>{" "}
                <button type="button" class="link" id="object-link" onClick={() => copyLink(node().id)}>
                  {T("Скопировать ссылку")}
                </button>
              </span>
            </header>
            <Show
              when={sel().found}
              fallback={
                <p class="pad muted">
                  {node().subscription
                    ? T("Сервер из подписки: в YAML его нет, состав меняется при обновлении.")
                    : T("У этого объекта нет своего места в YAML.")}
                </p>
              }
            >
              <form id="object-form" class="pad" onSubmit={submit}>
                <textarea
                  id="object-source"
                  rows="9"
                  spellcheck={false}
                  wrap="off"
                  readonly={demo()}
                  aria-label={T("Объект YAML")}
                  value={form.get().text}
                  onInput={(e) => form.set({ ...form.v, text: e.currentTarget.value })}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
                      e.preventDefault();
                      e.stopPropagation();
                      e.currentTarget.form.requestSubmit(e.currentTarget.form.querySelector("[type=submit]"));
                    }
                  }}
                />
                <YamlInk text={form.get().text} />
                <Show when={error()}>
                  {(e) => (
                    <div
                      id="object-error"
                      class="bad"
                      role="alert"
                      ref={(el) =>
                        el.addEventListener(
                          "click",
                          (x) => {
                            if (x.target.closest("[data-line]")) {
                              x.preventDefault();
                              x.stopPropagation();
                              toForm(e());
                            }
                          },
                          true,
                        )
                      }
                    >
                      <ErrorText error={e()} />
                      <ErrorExtras error={e()} />
                    </div>
                  )}
                </Show>
                <div class="actions">
                  <Act type="submit" class="primary" busy={T("Проверяется…")} disabled={demo() || locked()}>
                    {T("Обновить черновик")}
                  </Act>
                </div>
              </form>
            </Show>
          </div>
        );
      }}
    </Show>
  );
}
