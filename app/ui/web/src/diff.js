// Lines of two texts compared: rows of [sign, text, old number, new number] with sign ' ', '-' or '+'.
export function diff(a, b) {
  const x = a.split("\n"),
    y = b.split("\n"),
    rows = [];
  let head = 0,
    tail = 0;
  while (head < x.length && head < y.length && x[head] === y[head]) head++;
  while (tail < x.length - head && tail < y.length - head && x[x.length - 1 - tail] === y[y.length - 1 - tail]) tail++;
  const signs = [..." ".repeat(head), ...middle(x.slice(head, x.length - tail), y.slice(head, y.length - tail)), ..." ".repeat(tail)];
  let i = 0,
    j = 0;
  for (const s of signs) {
    rows.push([s, s === "+" ? y[j] : x[i], 0, 0]);
    if (s !== "+") i++;
    if (s !== "-") j++;
  }
  return slide(rows);
}
// A block between equal lines is moved down while it may be: a list item then starts with its own first line.
function slide(rows) {
  for (let i = 0; i < rows.length;) {
    const s = rows[i][0];
    let j = i;
    while (j < rows.length && rows[j][0] === s) j++;
    if (s !== " " && (!i || rows[i - 1][0] === " "))
      for (; rows[j]?.[0] === " " && rows[j][1] === rows[i][1]; i++, j++) {
        rows[i][0] = " ";
        rows[j][0] = s;
      }
    i = Math.max(j, i + 1);
  }
  let o = 0,
    n = 0;
  for (const r of rows) {
    r[2] = r[0] === "+" ? null : ++o;
    r[3] = r[0] === "-" ? null : ++n;
  }
  return rows;
}

// Myers' shortest edit. shortcut: over 1500 edits the whole middle is shown as replaced, raise it when such drafts need a finer view.
function middle(x, y) {
  const n = x.length,
    m = y.length,
    most = Math.min(n + m, 1500),
    seen = [];
  let v = new Map([[1, 0]]);
  for (let d = 0; d <= most; d++) {
    seen.push(new Map(v));
    for (let k = -d; k <= d; k += 2) {
      let i = k === -d || (k !== d && v.get(k - 1) < v.get(k + 1)) ? v.get(k + 1) : v.get(k - 1) + 1,
        j = i - k;
      while (i < n && j < m && x[i] === y[j]) {
        i++;
        j++;
      }
      v.set(k, i);
      if (i >= n && j >= m) return back(seen, n, m);
    }
  }
  return [..."-".repeat(n), ..."+".repeat(m)];
}
function back(seen, i, j) {
  const out = [];
  for (let d = seen.length - 1; d >= 0; d--) {
    const v = seen[d],
      k = i - j,
      up = k === -d || (k !== d && v.get(k - 1) < v.get(k + 1)),
      from = up ? k + 1 : k - 1,
      pi = v.get(from),
      pj = pi - from;
    while (i > pi && j > pj && i > 0 && j > 0) {
      out.push(" ");
      i--;
      j--;
    }
    if (d) {
      out.push(up ? "+" : "-");
      i = pi;
      j = pj;
    }
  }
  return out.reverse();
}

/** The rows in parts: changed ones with three lines around, and folds `{ fold: rows }` between them. */
export function parts(rows, around = 3) {
  const near = new Uint8Array(rows.length),
    out = [];
  rows.forEach((r, i) => {
    if (r[0] !== " ") near.fill(1, Math.max(0, i - around), i + around + 1);
  });
  for (let i = 0; i < rows.length;) {
    let j = i;
    while (j < rows.length && near[j] === near[i]) j++;
    // A fold of one line would take the place of that line.
    out.push(near[i] || j - i < 2 ? { rows: rows.slice(i, j) } : { fold: rows.slice(i, j) });
    i = j;
  }
  return out;
}

/** What the draft takes back of the changes the running version got after the draft was started from `base`:
 *  `lost` — its new lines the draft has not, `back` — lines it dropped and the draft has again. */
export function undone(base, active, draft) {
  const mine = diff(active, draft),
    dropped = new Set(mine.filter((r) => r[0] === "-").map((r) => r[2])),
    added = new Set(mine.filter((r) => r[0] === "+").map((r) => r[1]));
  const theirs = base === null ? mine.filter((r) => r[0] === "-").map((r) => ["+", r[1], null, r[2]]) : diff(base, active);
  return {
    lost: theirs.filter((r) => r[0] === "+" && r[1].trim() && dropped.has(r[3])).map((r) => [r[3], r[1]]),
    back: theirs.filter((r) => r[0] === "-" && r[1].trim() && added.has(r[1])).map((r) => r[1]),
  };
}
