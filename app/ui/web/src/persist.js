// Storage a browser may refuse: a page opened with it closed works and keeps nothing.
const area = name => ({
  get(k) { try { return window[name].getItem(k); } catch { return null; } },
  set(k, v) { try { window[name].setItem(k, v); } catch {} },
  del(k) { try { window[name].removeItem(k); } catch {} },
  clear() { try { window[name].clear(); } catch {} },
});
/** What outlives a reload of the tab. */
export const tab = area('sessionStorage');
export const prefs = area('localStorage');
