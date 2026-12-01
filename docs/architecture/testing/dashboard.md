English | [Русский](../../ru/architecture/testing/dashboard.md)

# Dashboard: `tests/dashboard`

The Admin API and the browser dashboard ([ui](../crates/ui.md)) are checked as a black box: Python —
the HTTP contracts, `.mjs` — a real browser through the Chrome DevTools Protocol.

## Python

- `test_admin.py` — API contracts against a live process: it writes a configuration (the
  `config()` function — a SOCKS inbound on loopback, outbounds, groups), starts
  `OURS_BINARY run -c <file> --dashboard 127.0.0.1:<port>` and checks: authorization, `Host`,
  `Origin`, the CSP of static files; limits and smuggling of raw HTTP; route simulation on the active
  rules; editing an object without changing the rest of the YAML and the active configuration; preview,
  apply, rollback; a revision conflict; a selector and closing a connection; saving and an external
  reload; the event history; UDP observation; group probes with real HTTP checks; the API version
  and `404` on a path without a version; responses matching the schema `docs/usage/admin-api.json`; that
  a long probe does not delay other requests.
- `test_demo.py` — the demo data are checked against the real routing engine (the `explain` CLI),
  for `example.yaml` and `diagram.yaml`.

```sh
python3 tests/run.py -- python3 tests/dashboard/test_admin.py
python3 tests/run.py -- python3 tests/dashboard/test_demo.py
```

`OURS_BINARY` defaults to `debug/ours` in `$CARGO_TARGET_DIR`, or without it — in the repository root's
`target/`.

## Demo: `demo.py`

Read-only: no proxy listeners, TPROXY or packet injection. Connections and counters are
synthetic, rule traces come from the real `explain` against pinned rule-set snapshots
(`tests/dashboard/rule-sets/`: `*.json` sources, compiled `*.srs` and their hashes in
`snapshots.json`). It serves static files from
`app/ui/assets` and the read resources of `/api/v1/` (`status`, `config`, `connections`, `groups`,
`events`, `subscriptions`); modifying requests, except `/api/v1/route`, get `403`.

```sh
python3 tests/dashboard/demo.py [--binary …] [--config tests/dashboard/example.yaml] [--port 9091]
```

It prints `DEMO …: http://127.0.0.1:<port>/#token=<token>`.

## Browser (`.mjs`)

Run the live dashboard, rule editor and offline scenarios with one command. This starts headless
Chromium with a temporary profile and a fresh `ours` process for each scenario. It requires Node
with built-in WebSocket support, Chromium and a built dashboard-enabled `ours` binary.

The scenarios read and change the page through the names in `page.mjs` (`state`, `tab()`,
`selectObject()`, `setSource()`…): they are installed before the page loads, over the modules the
dashboard exposes as `window.ours`, and every write is applied to the DOM at once. The page is in
Russian in the scenarios unless the browser already chose another language.

```sh
python3 tests/run.py -- python3 tests/dashboard/test_browser.py
```

Set `CHROMIUM_BINARY` if Chromium is outside `PATH`. `OURS_BINARY` and `CARGO_TARGET_DIR` work
as above. For scenarios that need other fixtures, start Chromium and the fixture manually.

1. Start headless Chromium with `--remote-debugging-port=18773` (the CDP address can be changed with
   `CDP_URL`, by default `http://127.0.0.1:18773/json`).
2. Start the object under test and write the URL with the token it prints into the file
   `DASHBOARD_URL_FILE` (by default `/tmp/dashboard-live-url`). The scripts do not print the URL and the token.
3. `node tests/dashboard/<scenario>.mjs`. Screenshots go to `ARTIFACT_DIR`
   (by default `/tmp/dashboard-browser-evidence`).

| Scenario | Against what | What it checks |
|---|---|---|
| `demo-browser.mjs` | `demo.py` with `example.yaml` | the demo label, the DNS rules block, TPROXY and five rule-sets, a layout without overlaps, changes are forbidden |
| `direction-drag.mjs` | `demo.py` with `example.yaml` | the direction "inbound → rules → outbounds", refusals as actions, all edges, dragging the background with the mouse |
| `diagram.mjs` | `demo.py --config tests/dashboard/diagram.yaml` | rules in the original order, rule blocks instead of aggregates, DNS hijack, fakeip, finals |
| `browser.mjs` | a live `run -c <test_admin config> --dashboard` | the token removed from the address, the editor, a draft, preview → apply, connections and their trace, mobile width |
| `basic-auth.mjs` | a live `run` with `admin.users` (`ADMIN_USER`/`ADMIN_PASSWORD`, by default `admin`/`secret`) | in a separate browser context: a Basic challenge on the page itself, answered through `Fetch.continueWithAuth` as from the login window, all requests with `Basic`, without `Bearer`; the token field is hidden; a token left in `sessionStorage` is not sent |
| `graph-theme.mjs` | a live `run … --dashboard` | the block grid, a group to the left of/above its members, a selector choice, panning |
| `diagram-edit.mjs` | a live `run … --dashboard` | editing rules and DNS servers as a draft, keyboard tabs and rule reordering, apply through the API, decline or confirm rollback |
| `connections.mjs` | a live `run … --dashboard` with a long destination or outbound tag | the connections table at 1280 and 390 px without overflowing the panel; ~4350 connections (the `/api/v1/connections` response is padded through CDP `Fetch`): bounded rendering, focus during polling, searching by values, sorting, the detail in view |
| `draft-offline.mjs` | a live `run … --dashboard` | no connection and a foreign token — the "no connection" status, Russian text, actions blocked; `beforeunload` and `confirm` with a changed draft, rollback does not touch the draft, "Undo edit" and "Reset draft"; with `OURS_PID` — a real stop of the process |
| `texts.mjs` | a live `run … --dashboard`, the rule `domain_suffix: blocked.test` → `to: block`, two connections through SOCKS: an open one and one to `blocked.test:443` | server texts in Russian and without `{:?}`: the route check, preview changes, connection states; durations in `м`/`ч`/`д`, connection start, event times, the "event ↔ connection" links |
| `first-open.mjs` | a live `run … --dashboard` without `admin.users` | in a separate context: without a token — only the login form with a `journalctl` hint, a wrong token is called wrong; `localhost` and another port (a tunnel) are accepted; a foreign `Host` on `/` — an HTML hint, on the API — `403` |
| `phone.mjs` | a live `run … --dashboard` (applies a group member with a long tag) | 390 px: no section scrolls sideways, fields do not overflow the panel; the bottom tab bar does not hide the end of the page, the theme is in the «more» menu |
| `graph-zoom.mjs` | a live `run … --dashboard` (a large config only as a draft) | 60 outbounds, 6 groups, 81 rules: fitting no smaller than 60 % from the inbounds, zooming with the wheel and pinch around a point, a long tag does not hide a rule condition; a small graph on a phone |
| `graph-groups.mjs` | a live `run … --dashboard` (applies groups of eight members: `manual`, `delay` with `pick: 3` and `pick: 7`, probes — to the scenario's local HTTP server) | no more than five members, the chosen ones first and marked, "K more" expands and collapses (with the mouse and the keyboard), links of collapsed ones go from that row; zoom below 60 % by hand; zoom, position and expanded groups are not written to `localStorage` before leaving and survive `visibilitychange`/navigation, the position is bounded by the graph, for another graph — only the zoom; "Expand"/"Collapse"/`Esc`, focus on the button; 390 px without sideways scrolling |
| `config-errors.mjs` | a live `run … --dashboard` | an error with a position — just one, line numbers in the editor, the link puts the cursor at the line and column, including from editing an object in the graph |

- The dashboard asks for confirmation when leaving a page with a changed draft. A scenario
  that leaves the draft changed after keyboard or mouse input through CDP will delay the
  navigation of the next one; scenarios end with a draft equal to the active configuration.
- The graph view (zoom, position, expanded groups) is saved in the page origin's `localStorage`
  when leaving it. Live scenarios have their own port per process, the demo — a shared
  `9091`: a scenario that needs the default fit calls `fitGraph()` or clears
  `localStorage` (`Storage.clearDataForOrigin`).
- `graph-checks.mjs` is not a scenario but graph geometry helpers injected into the page.
- For live scenarios — **a fresh process for each**: they change the configuration (apply,
  rollback), and the next one must start from the original.
- `browser.mjs` requires at least one live connection: before running it, send traffic through the
  configuration's SOCKS inbound (for example, `curl --socks5 127.0.0.1:<port> …`), otherwise the
  connections tab has nothing to show.
