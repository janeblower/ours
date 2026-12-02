// The Russian site mirrors the English one under ru/; Material keeps the page only on the way
// from the root site to a nested one, so the switch is done here in both directions.
document.addEventListener("click", (event) => {
  const link = event.target.closest("a.md-select__link[hreflang]");
  if (!link || event.metaKey || event.ctrlKey) return;
  try { localStorage.setItem("ours.language", link.hreflang); } catch (e) { /* no storage */ }
  const roots = [...document.querySelectorAll("a.md-select__link[hreflang]")]
    .map((a) => a.href)
    .sort((a, b) => b.length - a.length);
  const here = roots.find((root) => location.href.startsWith(root));
  if (!here) return;
  event.preventDefault();
  event.stopPropagation();
  location.href = link.href + location.href.slice(here.length);
}, true);

const following = (element, selector) => {
  for (let next = element.nextElementSibling; next; next = next.nextElementSibling) {
    const found = next.matches(selector) ? next : next.querySelector(selector);
    if (found) return found;
  }
  return null;
};

// The table after <div class="ours-filter" data-column="N" data-all="All"> gets buttons for the
// values of its column N.
document.querySelectorAll(".ours-filter").forEach((box) => {
  const table = following(box, "table");
  if (!table) return;
  const column = Number(box.dataset.column);
  const rows = [...table.tBodies[0].rows];
  const value = (row) => row.cells[column].textContent.trim();
  const values = [box.dataset.all, ...new Set(rows.map(value))];
  const group = document.createElement("div");
  group.className = "ours-seg";
  group.setAttribute("role", "group");
  values.forEach((name, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = name;
    button.setAttribute("aria-pressed", String(index === 0));
    button.onclick = () => {
      group.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === button)));
      rows.forEach((row) => { row.hidden = index !== 0 && value(row) !== name; });
    };
    group.append(button);
  });
  box.append(group);
});

// The build.toml block after <div class="ours-picker"> becomes a form: one checkbox per
// true/false key, and the block shows the file with the choices made. data-needs is the table of
// what needs what from the page (docs/website/hooks.py): ticking a key ticks what it needs,
// unticking one unticks what needs it.
// The setups of docs/usage/examples; what their keys need is ticked with them.
const PRESETS = [
  ["Everything", "Всё", null],
  ["VPS server", "Сервер на VPS", [
    "protocols.vless.inbound", "protocols.hysteria2.inbound", "protocols.direct.outbound",
    "protocols.block.outbound", "tls.enabled", "routing.router", "routing.rules.ip", "app.dashboard",
  ]],
  ["Router client", "Клиент на роутере", [
    "protocols.tproxy.auto-nft", "protocols.direct.outbound", "protocols.vless.outbound",
    "protocols.trojan.outbound", "protocols.shadowsocks.outbound", "protocols.hysteria2.outbound",
    "transports.ws", "transports.grpc", "routing.group.probe", "routing.rules.ip",
    "routing.rules.domain", "routing.rule-sets.inline", "dns.udp", "dns.https", "dns.fakeip",
    "subscriptions.links", "subscriptions.xray", "subscriptions.clash",
  ]],
  ["Minimal", "Минимум", [
    "protocols.mixed.inbound", "protocols.vless.outbound", "protocols.direct.outbound",
    "tls.enabled", "routing.router",
  ]],
];

document.querySelectorAll(".ours-picker").forEach((picker) => {
  const code = following(picker, "pre code");
  if (!code) return;
  const ru = document.documentElement.lang.startsWith("ru");
  const lines = code.textContent.replace(/\n$/, "").split("\n");
  const boxes = [];
  let fieldset = null;
  lines.forEach((line, index) => {
    const section = line.match(/^\[([^\]]+)\]/);
    if (section) {
      fieldset = document.createElement("fieldset");
      const legend = document.createElement("legend");
      legend.textContent = section[1];
      fieldset.append(legend);
      picker.append(fieldset);
      return;
    }
    const pair = line.match(/^([\w-]+) = (.*)$/);
    if (!pair || !fieldset) return;
    const [, key, value] = pair;
    const prefix = `${fieldset.firstChild.textContent}.${key}`;
    const add = (parent, label, sub, on) => {
      const element = document.createElement("label");
      const input = document.createElement("input");
      input.type = "checkbox";
      input.checked = input.defaultChecked = on;
      input.dataset.line = index;
      input.dataset.key = sub ? `${prefix}.${sub}` : prefix;
      if (sub) input.dataset.sub = sub;
      element.append(input, label);
      parent.append(element);
      boxes.push(input);
    };
    if (/^(true|false)\b/.test(value)) add(fieldset, key, null, value.startsWith("true"));
    if (!value.startsWith("{")) return;
    const subs = [...value.matchAll(/([\w-]+) = (true|false)/g)];
    // Only protocols get a row each; elsewhere a table like `group = { enabled, probe }` reads as
    // ordinary keys of its section.
    if (fieldset.firstChild.textContent !== "protocols") {
      subs.forEach(([, sub, on]) => add(fieldset, sub === "enabled" ? key : `${key}.${sub}`, sub, on === "true"));
      return;
    }
    const row = document.createElement("div");
    row.className = "ours-row";
    const name = document.createElement("span");
    name.textContent = key;
    row.append(name);
    const short = { inbound: "in", outbound: "out" };
    subs.forEach(([, sub, on]) => add(row, short[sub] || sub, sub, on === "true"));
    if (row.childElementCount > 1) fieldset.append(row);
  });
  picker.querySelectorAll("fieldset").forEach((set) => { if (set.childElementCount === 1) set.remove(); });

  const needs = JSON.parse(picker.dataset.needs || "{}");
  const neededBy = {};
  Object.entries(needs).forEach(([key, list]) => list.forEach((need) => (neededBy[need] ||= []).push(key)));
  const byKey = Object.fromEntries(boxes.map((box) => [box.dataset.key, box]));
  boxes.forEach((box) => {
    const list = needs[box.dataset.key];
    if (list) box.parentElement.title = (ru ? "Нужно: " : "Needs: ") + list.join(", ");
  });
  const reach = (key, edges, seen = new Set([key])) => {
    (edges[key] || []).forEach((next) => { if (!seen.has(next)) reach(next, edges, seen.add(next)); });
    return seen;
  };
  const follow = (box) => reach(box.dataset.key, box.checked ? needs : neededBy).forEach((key) => {
    const other = byKey[key];
    if (!other || other.checked === box.checked) return;
    other.checked = box.checked;
    const label = other.parentElement;
    label.classList.remove("ours-auto");
    void label.offsetWidth;
    label.classList.add("ours-auto");
  });

  const layout = document.createElement("div");
  layout.className = "ours-builder";
  const out = document.createElement("div");
  out.className = "ours-out";
  const warning = document.createElement("p");
  warning.className = "ours-warn";
  warning.setAttribute("role", "status");
  picker.before(layout);
  out.append(warning, code.closest(".highlight") || code.closest("pre"));
  layout.append(picker, out);

  // Rewriting the block drops Pygments' spans; this puts the same classes back for build.toml's
  // small subset of TOML.
  const escape = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  const toml = (source) => source.replace(
    /(#.*)|(^\[[^\]\n]*\])|("(?:[^"\\\n]|\\.)*")|\b(true|false)\b|([\w-]+)(?= = )|(=)|([{},])|([^#"\[\]{},=\w]+|[\w-]+|.)/gm,
    (m, comment, table, string, bool, key, eq, punct) => {
      const cls = comment ? "c1" : table ? "k" : string ? "s2" : bool ? "kc" : key ? "n" : eq ? "o" : punct ? "p" : "";
      return cls ? `<span class="${cls}">${escape(m)}</span>` : escape(m);
    });
  const sides = (names) => boxes.some((box) => box.checked && names.includes(box.dataset.sub));
  const render = () => {
    const text = [...lines];
    boxes.forEach((box) => {
      const i = Number(box.dataset.line);
      text[i] = box.dataset.sub
        ? text[i].replace(new RegExp(`\\b${box.dataset.sub} = (true|false)`), `${box.dataset.sub} = ${box.checked}`)
        : text[i].replace(/= (true|false)/, `= ${box.checked}`);
    });
    code.innerHTML = toml(text.join("\n") + "\n");
    const missing = [];
    if (!sides(["inbound", "endpoint"])) missing.push(ru ? "ни одного inbound: принимать соединения нечем" : "no inbound: nothing accepts connections");
    if (!sides(["outbound", "endpoint"])) missing.push(ru ? "ни одного outbound: отправлять соединения некуда" : "no outbound: connections have nowhere to go");
    warning.textContent = missing.length ? (ru ? "В сборке " : "The build has ") + missing.join("; ") + "." : "";
    warning.hidden = !missing.length;
  };

  const presets = document.createElement("div");
  presets.className = "ours-seg";
  presets.setAttribute("role", "group");
  const press = (pressed) => presets.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === pressed)));
  PRESETS.forEach(([en, russian, keys], index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = ru ? russian : en;
    button.setAttribute("aria-pressed", String(index === 0));
    button.onclick = () => {
      boxes.forEach((box) => { box.checked = keys ? keys.includes(box.dataset.key) : box.defaultChecked; });
      boxes.filter((box) => box.checked).forEach(follow);
      press(button);
      render();
    };
    presets.append(button);
  });
  layout.before(presets);

  picker.addEventListener("change", (event) => {
    follow(event.target);
    press(null);
    render();
  });
  render();
});

// The tables of docs/architecture/differences: the first word of a status or a verdict is one of a
// few (README.md of that directory) and becomes a tag, so a column reads at a glance.
const TAGS = {
  no: "bad", нет: "bad", partial: "warn", частично: "warn", silent: "warn", молча: "warn",
  different: "info", иначе: "info", beyond: "good", сверх: "good", present: "good", есть: "good",
  missing: "warn", "не доделано": "warn", "rarely needed": "muted", "редко нужно": "muted",
  junk: "muted", мусор: "muted",
  platform: "muted", платформа: "muted",
};
const TAG = new RegExp(`^\\s*(?:<strong>)?(${Object.keys(TAGS).sort((x, y) => y.length - x.length).join("|")})(?:</strong>)?(?=[\\s:;,—(]|$)[:;,]?\\s*`, "iu");
document.querySelectorAll(".md-typeset table").forEach((table) => {
  const head = [...table.tHead?.rows[0]?.cells || []].map((cell) => cell.textContent.trim());
  const columns = ["Status", "Статус", "Verdict", "Оценка"].map((name) => head.indexOf(name)).filter((i) => i >= 0);
  const where = head.findIndex((name) => name === "Where" || name === "Где");
  if (!columns.length) return;
  table.dataset.diff = "";
  [...table.tBodies[0].rows].forEach((row) => {
    if (where >= 0 && row.cells[where]) row.cells[where].classList.add("ours-where");
    columns.forEach((i) => {
      const cell = row.cells[i];
      if (!cell) return;
      cell.innerHTML = cell.innerHTML.replace(TAG, (all, word) =>
        `<span class="ours-tag" data-kind="${TAGS[word.toLowerCase()]}">${word}</span> `);
    });
  });
});
