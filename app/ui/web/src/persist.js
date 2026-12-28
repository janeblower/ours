// Storage a browser may refuse: a page opened with it closed works and keeps things until it goes.
const area = (name) => {
  const own = new Map();
  return {
    get(k) {
      try {
        return own.get(k) ?? window[name].getItem(k);
      } catch {
        return null;
      }
    },
    set(k, v) {
      try {
        window[name].setItem(k, v);
        own.delete(k);
      } catch {
        own.set(k, String(v));
      }
    },
    del(k) {
      own.delete(k);
      try {
        window[name].removeItem(k);
      } catch {}
    },
    clear() {
      own.clear();
      try {
        window[name].clear();
      } catch {}
    },
  };
};
/** What outlives a reload of the tab. */
export const tab = area("sessionStorage");
export const prefs = area("localStorage");
