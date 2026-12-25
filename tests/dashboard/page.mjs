import fs from 'node:fs/promises';
import assert from 'node:assert/strict';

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

const KEYS = { Enter: 13, Escape: 27, Tab: 9, ' ': 32 };

/** Opens the page of DASHBOARD_URL_FILE in the running Chromium (CDP_URL) and gives what a
 *  scenario drives it with. Nothing here sleeps for a fixed time: every step waits for what it
 *  is to see. Never prints the URL/token. */
export async function openPage(name, { width = 1280, height = 900, mobile = false, lang = 'ru' } = {}) {
  const root = process.env.ARTIFACT_DIR || '/tmp/dashboard-browser-evidence';
  await fs.mkdir(root, { recursive: true });
  const url = (await fs.readFile(process.env.DASHBOARD_URL_FILE || '/tmp/dashboard-live-url', 'utf8')).trim();
  const pages = await (await fetch(process.env.CDP_URL || 'http://127.0.0.1:18773/json')).json();
  const ws = new WebSocket(pages.find(p => p.type === 'page').webSocketDebuggerUrl);
  await new Promise(r => { ws.onopen = r; });
  const pending = new Map(), errors = [], checks = [], failed = [];
  let seq = 0;
  ws.onmessage = e => {
    const m = JSON.parse(e.data), p = pending.get(m.id);
    pending.delete(m.id);
    if (p) m.error ? p.reject(Error(JSON.stringify(m.error))) : p.resolve(m.result);
    if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text);
  };
  const send = (method, params = {}) => new Promise((resolve, reject) => { const id = ++seq; pending.set(id, { resolve, reject }); ws.send(JSON.stringify({ id, method, params })); });
  const evaluate = async expression => {
    const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, replMode: true });
    if (r.exceptionDetails) throw Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  // Waits for `true`; anything else is returned as it last was. After a failure nothing is waited for
  // long, so that a broken page is told of before the time of the scenario is up.
  const settle = async expression => {
    let value;
    for (const end = Date.now() + (failed.length ? 1e3 : 10e3); (value = await evaluate(expression)) !== true && Date.now() < end;) await new Promise(r => setTimeout(r, 50));
    return value;
  };
  const told = '[$("notice"),$("toast"),$("ask")].map(e=>e?.textContent).filter(Boolean).join(" | ")';
  const page = {
    evaluate,
    until: async expression => { if (await settle(`!!(${expression})`) !== true) throw Error([`Timeout: ${expression} · ${await evaluate(told)}`, ...failed.map(f => `failed before: ${f}`)].join('\n')); },
    check: async (what, expression) => { const value = await settle(expression); value === true ? checks.push(what) : failed.push(`${what}: ${JSON.stringify(value)}`); },
    /** Presses what `selector` finds, once it can be pressed. */
    click: async selector => {
      const e = `document.querySelector(${JSON.stringify(selector)})`;
      await page.until(`(e=>e&&!e.disabled&&e.getAttribute("aria-disabled")!=="true"&&e.checkVisibility())(${e})`);
      await evaluate(`${e}.click();ours.flush()`);
    },
    press: async (key, modifiers = 0) => {
      const text = key === 'Enter' ? '\r' : key === ' ' ? ' ' : undefined, of = { key, windowsVirtualKeyCode: KEYS[key], modifiers };
      await send('Input.dispatchKeyEvent', { type: text ? 'keyDown' : 'rawKeyDown', ...of, ...(text ? { text } : {}) });
      await send('Input.dispatchKeyEvent', { type: 'keyUp', ...of });
    },
    /** Whether the text of `selector` has all of `parts`. */
    says: (selector, ...parts) => `(t=>${JSON.stringify(parts)}.every(p=>t.includes(p))||t)(document.querySelector(${JSON.stringify(selector)})?.textContent??"no ${selector.replace(/"/g, "'")}")`,
    finish: () => {
      ws.close();
      assert.deepEqual(errors, [], 'uncaught browser exceptions');
      assert.deepEqual(failed, [], 'failed checks');
      console.log(`PASS ${name}: ${checks.length} browser checks`);
    },
  };
  await send('Page.enable'); await send('Runtime.enable');
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `localStorage.setItem('dashboard-lang', '${lang}');` + pageNames });
  await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile });
  await send('Page.navigate', { url });
  await page.until('typeof state!=="undefined"&&state&&!refreshing');
  return page;
}
