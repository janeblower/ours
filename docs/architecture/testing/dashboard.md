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
  and `404` on a path without a version; every answer of every
  request against the schema `docs/usage/admin-api.json`, a field it does not describe included; that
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
`snapshots.json`). It serves the page, built
from `app/ui/web` with Bun at the start, and the read resources of `/api/v1/` (`status`, `config`, `connections`, `groups`,
`events`, `subscriptions`); modifying requests, except `/api/v1/route`, get `403`.

```sh
python3 tests/dashboard/demo.py [--binary …] [--config tests/dashboard/example.yaml] [--port 9091]
```

It prints `DEMO …: http://127.0.0.1:<port>/#token=<token>`.

## Browser (`.mjs`)

`test_browser.py` runs every scenario of the table below, CI too. It starts headless Chromium with
a temporary profile and, for each scenario, a fresh `ours` process with the configuration the table
names or `demo.py`. It requires Node
with built-in WebSocket support, Chromium and a built dashboard-enabled `ours` binary.

The scenarios read and change the page through the names in `page.mjs` (`state`, `tab()`,
`selectObject()`, `setSource()`…): they are installed before the page loads, over the modules the
dashboard exposes as `window.ours` only to a page that set `window.oursChecks` before it loaded, and every write is applied to the DOM at once. `page.mjs` sets the dashboard language to Russian
(`dashboard-lang`) unless one is stored, because the scenarios check Russian texts.

```sh
python3 tests/run.py -- python3 tests/dashboard/test_browser.py
```

Set `CHROMIUM_BINARY` if Chromium is outside `PATH`. `OURS_BINARY` and `CARGO_TARGET_DIR` work
as above. One scenario can also be run by hand:

1. Start headless Chromium with `--remote-debugging-port=18773` (the CDP address can be changed with
   `CDP_URL`, by default `http://127.0.0.1:18773/json`).
2. Start the object under test and write the URL with the token it prints into the file
   `DASHBOARD_URL_FILE` (by default `/tmp/dashboard-live-url`). The scripts do not print the URL and the token.
3. `node tests/dashboard/<scenario>.mjs`. Screenshots go to `ARTIFACT_DIR`
   (by default `/tmp/dashboard-browser-evidence`).

| Scenario | Against what | What it checks |
|---|---|---|
| `demo-browser.mjs` | `demo.py` with `example.yaml` | the demo label, the DNS rules, a layout without overlaps, changes are forbidden |
| `direction-drag.mjs` | `demo.py` with `example.yaml` | the direction of the graph, all edges, dragging the background |
| `diagram.mjs` | `demo.py --config tests/dashboard/diagram.yaml` | rules in their order, DNS hijack, fakeip, finals |
| `browser.mjs` | a live `run -c <test_admin config> --dashboard` | the editor, a draft, preview → apply, connections and their trace, mobile width |
| `basic-auth.mjs` | a live `run` with `admin.users` (`ADMIN_USER`/`ADMIN_PASSWORD`, by default `admin`/`secret`) | the sign-in form and a session instead of a token |
| `graph-theme.mjs` | a live `run … --dashboard` | the block grid, group placement, a selector choice, panning |
| `diagram-edit.mjs` | a live `run … --dashboard` | editing rules and DNS servers as a draft, apply, rollback |
| `connections.mjs` | a live `run … --dashboard` with a long destination or outbound tag | the connections table at 1280 and 390 px and with ~4350 connections |
| `draft-offline.mjs` | a live `run … --dashboard` | the "no connection" state and leaving a changed draft |
| `texts.mjs` | a live `run … --dashboard`, the rule `domain_suffix: blocked.test` → `to: block`, two connections through SOCKS: an open one and one to `blocked.test:443` | server texts in Russian, durations and event links |
| `first-open.mjs` | a live `run … --dashboard` without `admin.users` | the login form, accepted hosts and ports |
| `phone.mjs` | a live `run … --dashboard` (applies a group member with a long tag) | no sideways scrolling at 390 px |
| `graph-zoom.mjs` | a live `run … --dashboard` (a large config only as a draft) | fitting and zooming a large graph |
| `graph-groups.mjs` | a live `run … --dashboard` (applies groups of eight members: `manual`, `delay` with `pick: 3` and `pick: 7`, probes — to the scenario's local HTTP server) | collapsed and expanded groups, the saved zoom and position |
| `config-errors.mjs` | a live `run … --dashboard` | an error with a position leads to its line in the editor |
| `keyboard.mjs` | a live `run … --dashboard` with a connection open | Esc on the connection panel and the legend, the filter menu by real keys while the list is polled, the state of the link on a phone, signing out, `window.ours` only for the checks |
| `tabs.mjs` | a live `run … --dashboard`, `FREE_PORT` for a vless inbound | the Clients tab with a vless inbound's links, the Adblock tab a rule list brings, rollback |
| `trial.mjs` | a live `run … --dashboard`, `CONFIG_FILE`, `PASSWORD_HASH` of `secret` | applying on trial, saving with a copy, a file changed by another hand, adding by forms, a changed sign-in |
| `people.mjs` | a live `run … --dashboard` with the endpoint `wg` and the vless inbound `links`, `CONFIG_FILE` | a client added, shown with its QR code, refused under a taken name, removed; the file |
| `adblock.mjs` | a live `run … --dashboard` with `dns.listen` and `adblock`, two names asked for | the buttons that change the configuration, against the YAML; rollback |
| `overview.mjs` | a live `run … --dashboard` with a subscription in `SUBSCRIPTION_FILE`, a group with a probe, a connection open | updating the subscription, choosing a member, a probe, closing the connection |
| `english.mjs` | a live `run … --dashboard` with every section filled | no Russian left in English and no sideways scrolling at 390 px |

`units.mjs` needs no browser: it checks the parts of the page that are plain functions, and that
every text of `app/ui/web/src` has a translation. `test_browser.py` runs it in both languages.

`people.mjs` needs a TUN, so its test runs in a network namespace of its own (`unshare`). Where that
is not possible it is skipped; with `OURS_EXPECT=userns-tun`, as in CI, it fails instead.

A new scenario opens the page with `openPage()` of `page.mjs`: its steps wait for what they are to
see, so no fixed pauses are needed.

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
