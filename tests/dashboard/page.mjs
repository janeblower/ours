// The names the checks use for the page's state and actions, over the modules the page exposes
// as `window.ours`. Installed before the page loads (Page.addScriptToEvaluateOnNewDocument);
// every write and render call flushes, so the DOM is current when the next check reads it.
export const pageNames = `(() => {
  window.oursChecks = true;
  try { if (!localStorage.getItem('dashboard-lang')) localStorage.setItem('dashboard-lang', 'ru'); } catch {}
  const o = () => window.ours, s = () => o().store, g = () => o().graph, flush = () => o().flush();
  const model = () => s().model.v || {};
  const setModel = patch => { s().previewModel.set({ ...model(), ...patch }); flush(); };
  const names = {
    state: [() => s().snap.v],
    draftConfig: [() => model().config, v => setModel({ config: v })],
    draftGraph: [() => model().graph, v => setModel({ graph: v })],
    draftObjects: [() => model().objects],
    graphView: [() => g().graphView],
    savedGraph: [() => undefined, v => g().setSavedGraph(v)],
    READABLE_SCALE: [() => g().READABLE_SCALE],
    selectedId: [() => s().selectedConn.v, v => { s().selectedConn.set(v); flush(); }],
    paused: [() => s().paused.v, v => { s().paused.set(v); flush(); }],
    refreshing: [() => s().isRefreshing()],
    busy: [() => s().busy.v],
    object: [() => g().selection.v?.found],
    themeMode: [() => s().theme.v, v => { s().theme.set(v); document.documentElement.dataset.theme = v; flush(); }],
  };
  for (const [name, [get, set]] of Object.entries(names)) Object.defineProperty(window, name, { get: () => window.ours ? get() : undefined, set, configurable: true });
  const run = fn => (...a) => { const r = fn()(...a); flush(); return r; };
  Object.assign(window, {
    $: id => document.getElementById(id),
    tab: run(() => o().tab),
    refresh: (...a) => s().refresh(...a),
    login: (...a) => s().login(...a),
    // Types a text into a field, as the page hears it.
    fill: (id, value) => { const e = document.getElementById(id); Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e), 'value').set.call(e, value); e.dispatchEvent(new Event('input', { bubbles: true })); flush(); },
    // Answers the question of the page: presses its button and returns its text.
    answer: yes => { flush(); const q = document.getElementById('ask'), text = q?.textContent; document.getElementById(yes ? 'ask-yes' : 'ask-no')?.click(); flush(); return text; },
    api: (...a) => s().api(...a),
    preview: (...a) => { const p = s().preview(...a); flush(); return p; },
    action: (...a) => s().action(...a),
    setSource: run(() => s().editDraft),
    syncDraft: async () => { await s().syncDraft(); flush(); },
    clearPreview: () => { s().previewView.set(null); flush(); },
    clearNotice: () => { s().notice.set(null); flush(); },
    invalidate: () => { s().previewed.set(null); flush(); },
    selectObject: run(() => g().selectObject),
    configView: run(() => g().openConfig),
    fitGraph: run(() => g().fitGraph),
    renderGraph: run(() => g().renderGraph),
    drawEdges: run(() => g().drawEdges),
    closeGraphPopover: run(() => g().closeGraphPopover),
    focusGraph: run(() => g().focusGraph),
    clearGraphFocus: run(() => g().clearGraphFocus),
    graphNode: id => g().graphNode(id),
    traceDecision: c => o().trace.traceDecision(c),
    off: id => { const e = document.getElementById(id); return !e || e.disabled; },
    applyTheme: () => flush(),
    clearSelection: () => { g().pickObject(null); flush(); },
    pauseButton: () => document.querySelector('.view:not([hidden]) [data-pause]'),
    updateGraphGroups: () => { s().snap.set(s().snap.v); flush(); g().updateGraphGroups(); },
    renderOverview: () => { s().snap.set(s().snap.v); flush(); },
    renderConnections: () => { s().snap.set({ ...s().snap.v, connections: s().snap.v.connections.map(c => ({ ...c })) }); flush(); },
    renderEvents: () => { s().snap.set(s().snap.v); flush(); },
    renderDetail: () => { s().snap.set(s().snap.v); flush(); },
  });
})()`;
