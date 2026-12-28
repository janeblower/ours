// Storage a browser may refuse: a page opened with it closed works and keeps things until it goes.
type Area = { get: (k: string) => string | null; set: (k: string, v: string) => void; del: (k: string) => void; clear: () => void };
const area = (name: "sessionStorage" | "localStorage"): Area => {
  const own = new Map<string, string>();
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
        own.set(k, v);
      }
    },
    del(k) {
      own.delete(k);
      try {
        window[name].removeItem(k);
      } catch {
        // Nothing was kept there.
      }
    },
    clear() {
      own.clear();
      try {
        window[name].clear();
      } catch {
        // Nothing was kept there.
      }
    },
  };
};
/** What outlives a reload of the tab. */
export const tab = area("sessionStorage");
export const prefs = area("localStorage");
