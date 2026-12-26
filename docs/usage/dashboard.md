English | [Русский](../ru/usage/dashboard.md)

# Dashboard and Admin API

A running process can be watched and changed through the built-in HTTP Admin API and the browser
dashboard on top of it. Neither Node nor a separate web server is needed: the page is built into
the binary.

## Enabling

```sh
ours run -c config.yaml --dashboard 127.0.0.1:9090
```

or in the configuration, the [`admin`](config/admin.md) section:

```yaml
admin:
  listen: 127.0.0.1:9090
```

The `--dashboard` flag, if given, takes precedence over `admin.listen`. Without users
(`admin.users`) an address with a token appears on stderr:

```
Dashboard: http://127.0.0.1:9090/#token=4f2c…
```

Open it in a browser. The token is random and valid until the process restarts; the page removes
it from the address bar and remembers it until the tab is closed or **Sign out** in the side
panel forgets it. Without the token the page shows only a login form, where you can paste the
token.

The browser keeps the address with the token in its history, and **Sign out** does not cancel the
token: whoever opens that history gets in until the process restarts. On a shared computer, and for
a dashboard you keep on, set `admin.users`.

If systemd sends stderr to its journal,
ours prints the address without the token. Anywhere else the line is part of stderr, and a log
collected from it (a file, `docker logs`) holds the token of the run: where logs are shared,
configure `admin.users` to sign in with a name and password instead. See [Login](#login).

- The address is loopback only (`127.0.0.1`, `[::1]`): an external address is a startup error.
  The Admin API has no TLS, and both the token and the password travel in clear text. To reach it
  from another machine, forward the port over SSH: `ssh -L 9090:127.0.0.1:9090 router`, then open
  `http://127.0.0.1:<local port>/` (`localhost` works too). A reverse proxy with a public hostname
  or a path prefix is not supported.
- The Admin API works only together with `run`. Without `--dashboard` and `admin.listen` nothing
  is opened and no extra memory is spent on watching connections.

The dashboard is in Russian and English: the button next to the theme switch in the bottom left
changes the language, and on the first visit the browser's language picks it.

## Login

Two modes, chosen by `admin.users`:

| `admin.users` | How to log in |
|---|---|
| not set or empty | The random token of this run: `Authorization: Bearer <token>` on every `/api/*`; the dashboard's static files are open |
| set | The page's own form, or HTTP Basic: `Authorization: Basic base64(name:password)` on every `/api/*`; the token of the run is not accepted |

The dashboard's files (`/`, `/app.js`, …) are open in both modes: they hold no version,
configuration or names. With users stderr prints the address without `#token=`; without them, when
systemd takes stderr to its journal, the line names `ours generate password-hash` instead of the
token.

The page sends the name and password once, to `POST /api/v1/session`, and keeps the token of the
session it gets, never the password. A session ends:

- with **Sign out** (`POST /api/v1/session/close`);
- after 12 hours without requests, and after 7 days in any case;
- when the process stops;
- when the user's record in `admin.users` is gone or changed: the sessions of other users go on.

There are up to 64 sessions; past that the one unused the longest gives way. The process stores no
token, only its HMAC-SHA256. A user of role `metrics` gets no session.

A `401` says in `sign_in` which form signs in, `users` or `token`. With users it also carries
`WWW-Authenticate: Basic realm="ours", charset="UTF-8"` for `curl`, Prometheus and a browser that
opens the API itself; a request with `X-Ours-Page` or `Authorization: Bearer` is answered with
`Bearer` instead, so that the browser does not open a window of its own over the form.

```yaml
admin:
  listen: 127.0.0.1:9090
  users:
    - username: admin
      password_hash: "$argon2id$v=19$m=19456,t=2,p=1$…"
    - username: prometheus
      password_hash: "$argon2id$v=19$m=19456,t=2,p=1$…"
      role: metrics
```

The password is not stored in the configuration, only its argon2id hash in PHC format. The hash is
made by the command

```sh
ours generate password-hash            # asks for the password twice, without echo
printf '%s\n' "$PASS" | ours generate password-hash   # from stdin, the first line
```

with the parameters OWASP recommends (`m=19456,t=2,p=1`). A `password` field, a hash of another
algorithm (bcrypt, argon2i and the like), or argon2id weaker than `m=19456` KiB or `t=2` is a
configuration error with its location.

Roles:

| `role` | What is available |
|---|---|
| `admin` (default) | The dashboard and the whole API |
| `metrics` | Only `GET /api/v1/metrics`; everything else is `403` |

- Checking a hash is expensive (19 MiB of memory, tens of milliseconds of CPU), so it runs in a
  separate thread, no more than one at a time. A header that passed the check is remembered for
  10 minutes (up to 64 entries) as an HMAC-SHA256 with a random key of the process; the password
  itself is not stored. A configuration reload (`SIGHUP`, `--watch`, applying from the dashboard)
  forgets everything remembered.
- A wrong name or password is answered after a second. Refusals are logged at the `debug` level
  each, and at `info` the first one per minute, with the number of refusals since the previous
  such line.
- A reload applies new `admin.users` immediately. A new `admin.listen` too: the process starts
  listening on the new address and closes the old one (if the new address is taken, there is an
  error in the log and the old one stays). Turning on an Admin API that was not there at startup,
  or turning off a running one, takes a restart; the log warns about it.

## Build features

| Feature | What it gives |
|---|---|
| `api` | The Admin API (`/api/v1/*`) |
| `dashboard` | The dashboard page; enables `api` |

Both are in the default build. A build with `api` but without `dashboard` writes
`Admin API (no dashboard in this build)` and serves only the API. Without `api` the `--dashboard`
flag is a startup error.

## Dashboard sections

The dashboard polls for the process snapshot every two seconds while the tab is visible. Pause stops
polling until you choose Resume. The theme button cycles through the system, light and dark themes.
Help in each section says briefly what it is for.

The address of the page names the section, the search and the filters, so it can be bookmarked and the
browser's Back works. `/` goes to the search of the section. On a phone the sections are at the
bottom; the last two, the language, the theme and **Sign out** are under More.

If the process becomes unreachable, the dashboard marks the last snapshot as stale and disables
the actions until it reconnects. In token mode, after a restart open the newly printed
URL or enter the new token in the existing tab.

### Overview

- What needs attention: a default route or a group without a working outbound, a tunnel without a
  connection, a subscription that did not update or is over its limit, Adblock that filters nothing
  or has not loaded all its lists. A line leads to its place.
- Active connections, the speed and the bytes since the start, the uptime, separate counts of inbounds,
  outbounds, groups and rules, the default outbound.
- Tunnels: WireGuard and AmneziaWG peers with the client's name or the server's address, the state,
  the time since the last handshake, speed and bytes both ways. For a client `↓` is what it
  receives.
- Groups: the current choice separately for TCP and UDP, the latest probe delays. In `rank:
  manual` groups a member can be chosen by hand; Check measures the members of a group now.
- Traffic: how much each client or outbound transferred over 24 hours, 7 or 30 days
  ([Traffic history](#traffic-history)).
- Subscriptions: the source, the number of servers and how the last download changed it, what was
  skipped and why, traffic and expiry from the provider. After a failed download the error is shown
  with the date of the servers that stay in use. Update is in each row, Update all above the table.
- Route check: the inbound, the destination (an address or a URL), the network, the protocol found by
  sniffing and the source, and a trace of the rules, as in `ours explain`. Sniffing, DNS and process
  lookup are not performed. **DNS** beside it does the same for a name: which DNS rule takes it, which
  upstream would be asked and what Adblock decides; nobody is asked.

The names of outbounds, groups and clients lead to their connections.

### Config

**Graph** and **YAML** switch between the component graph and the editor. Changes gather in a draft and
do nothing until it is applied. The draft outlives a reload of the page, not signing out.

- The graph shows the components and the links between them: inbounds, rules, groups, outbounds, DNS,
  `detour` chains. A large graph opens at no less than 85 %, from the inbounds, and is moved from
  there: by the wheel, two fingers, dragging or the arrow keys. Ctrl and the wheel, a pinch and the
  buttons zoom from 5 to 180 %. There is a search by name, domain and address. A group with
  more than five members shows five: the currently chosen ones first (with `pick` above 1, all
  taken), and a "K more" line expands the others and collapses them back; the links of
  collapsed members go from that line. The browser remembers the zoom, position and expanded
  groups when you leave the page and restores them the next time it is opened; for another
  configuration, only the zoom. Expand gives the graph the whole window,
  Collapse or `Esc` returns it to the page.
- An object of the graph opens as its own YAML fragment; editing the object changes only its text, the
  rest of the file and the comments stay. An object can be duplicated or shown in the YAML. To reorder
  a rule, drag its number or open the rule and choose Up or Down. The number of a rule is its
  place in `route.rules`; the rules `dns.listen` adds by itself are marked.
- Add puts into the draft an inbound for clients (VLESS with REALITY, the keys are made by the
  server), an inbound for the home network, a server from a `vless://` link, a group that chooses by
  delay, a rule "site → outbound" or a list that blocks ads.
- The YAML editor has coloured syntax, line numbers and a line of the sections; `Tab` indents, `Esc`
  and then `Tab` leaves the field. The position in a check error ("line 29, column 7") is a link that
  puts the cursor at that place.
- The draft is checked by itself 1.5 seconds after typing; a text over 64 KiB only with Show changes
  (`Ctrl+Enter` or `Ctrl+S`). A check is a full build without applying. It says which lines differ,
  which components would be rebuilt, whose access is given or taken away and how many connections
  would be closed, why, kept and moved (an estimate).
- Apply reloads the running process with this text.
  Connection policies are as for any reload ([`reload`](config/reload.md)). Two changes are asked
  about first: a new address or users of the dashboard, and a draft that would undo what somebody
  else applied after it was started. With **Restore unless I confirm in 60 s** the text is applied
  [on trial](#applying-on-trial): without **Keep** the previous version comes back and the change
  returns to the draft.
- Undo edit takes back the last change of the draft, Reset draft all of them.
- Restore previous restores the previous active configuration after
  confirmation. The reload policy may close connections. An unapplied draft stays in the editor.
- Save to file writes the applied text to the configuration
  file, after a copy of its previous text to [`<file>.bak`](config/admin.md#the-copy-of-the-file). Available only if the process was started with a single `-c` (not `stdin`, not `-C`). The
  file is replaced atomically and keeps its mode and, where allowed, its owner; if the file
  changed on disk since it was read, or it is a symbolic link, the write is refused. With
  `--watch` the saved file is not loaded again.
- When a save is refused because the file changed on disk, **Read the file again** applies the file, and
  the change made here becomes a draft. If the file has a mistake, the section says so and shows the
  line: the process runs the previous version.
- Download gets the text of the draft or, without one, of the active configuration. It holds keys and
  passwords: to ask for help, show the output of `ours check --view` instead.

Applying and saving are separate steps: a configuration applied from the dashboard does not reach
the disk until it is saved. While the two differ, a bar offers to save.

### Connections

Live connections and the latest finished ones: the user, the inbound, the source and destination, the
domain (from the request, fakeip or sniffing), the chosen chain of outbounds and groups, duration,
volume and speed. A row opens the details: a graph of the route, the trace of the rules by which it was
chosen, the revision of the configuration that routed it. From there you can close the connection,
jump to the rule in the configuration or to the connection's events.

The search takes several words: a client, a domain, an address, an inbound, an outbound, a rule. The
switch leaves the active, the finished or the failed ones, the list **Sort** or a column header sets
the order. The **Filters** menu hides connections by client, outbound, inbound, network and
protocol, or leaves only one value. The `dns` protocol is left out by default. The browser
remembers the filters. A link from another section shows what it is about past the filters and does not
change them.

With a search or a filter, **Close shown** closes all active connections of the list, after a
question. While the pointer or the focus is in the table its rows keep their places, and new ones wait
behind the "N new" button.

Up to 4096 live and 256 finished connections are kept, and besides them the last 256 that failed;
up to 128 trace steps per connection. Records beyond that are skipped with a mark. Connections a
rule refused count as ordinary ones.

A connection that failed says who failed it: a rule, Adblock, the outbound's server, the site, the
DNS upstream or a group without members. A server that closed a connection before any reply is a
warning: check the key, though the site itself may have closed it. A DNS flow shows the last names
it asked for.

### Traffic history

`GET /api/v1/traffic?range=24h|7d|30d&by=client|outbound` gives bytes by the hour for 24 hours or by
the day (UTC) for 7 and 30 days. A client is the user who signed in, else the name of the WireGuard
peer, else the name from `adblock.clients`, else the source address; an outbound is the last one of
the chain, a group's member rather than the group. Queries to the built-in DNS are not counted. A
column names 64 clients or outbounds, the rest are added up under an empty name. Without a
[`cache`](config/cache.md) section the history lives until the process stops.

### Adblock

Without an [`adblock`](config/adblock.md) section it says so and offers an example for the draft, with a
`dns` section if there is none. At the top is whether the filter works, and why not: off in the config,
no `dns` section, stopped, paused, not all lists loaded. **Do not filter for 10 min** or **1 h** pauses
it, Resume ends the pause. Tabs:

- **Summary** — queries, blocked, allowlisted, average time and cache share over 24 hours, 7 or
  30 days, as far as `stats.retention` goes; a chart by hour (by day for 7 and 30 days), top names and
  clients, list hits, upstreams and whether their queries are filtered.
- **Log** — time, client, name and type, result (answered, blocked, blocked by CNAME,
  allowlisted, rewritten, not checked and why), rule and list, upstream and time or "cache". Block and
  Unblock add `||name^` or `@@||name^` to `adblock.rules`, remove your own rule that says the
  opposite and apply the change at once. `$important` is added when the rule would lose without it.
- **Lists and rules** — lists with their source, number of rules, update time, error with the next
  try, skipped lines; a switch, update and removal of each, adding by URL; your own rules, each checked
  before it is added; checking a domain or a URL, for anyone or for a client.
- **Clients** — configured clients and the ones active during the period.
- **Settings** — current values, stop until restart (without changing the config),
  turning off and on in the config (`adblock.enabled`), clearing the statistics and the log.

What changes the configuration here is applied at once, and the message about it offers to save it to
the file. If the draft already has other changes, the edit only joins them and is applied in Config.

### Events

The last 256 log records (not below `log.level`) and up to 256 `WARN` and `ERROR` records before
them, with filters by level and text: connection and DNS errors, group switches, reloads.

### Clients

WireGuard endpoints with their peers, and `vless`, `hysteria2`, `tuic` inbounds with their users: who is
online or when they were last seen, their connections and bytes since the start.

- Add takes a name, creates a peer or a user (like [`ours client add`](cli.md#ours-client)),
  applies the change immediately and shows what to give away: a link with a QR code and a subscription,
  or for WireGuard the `wg`/`awg` configuration with a QR code, sing-box and Xray. The private key of a
  WireGuard client is visible only this once.
- **Link** and **Config** show it again, for WireGuard without the key. **All links** collects those of
  one person from every inbound.
- The switch turns a client off and keeps its record; **New key** makes the old one useless;
  **Remove** deletes the record. All three close the client's sessions. Any change of a WireGuard
  client also closes the connections the others have open through the endpoint; their tunnels stay.
- **Server address** in the window is the domain or IP address clients reach the server at. The browser
  remembers it; left empty, the server chooses. A server that does not know its address asks for it.
- **DNS for clients** of a WireGuard endpoint goes into the configurations given out from then on.

A peer is appended to the endpoint's `config_file`; without one, and for a user, the YAML is changed. It
is saved to the file if the active configuration had been saved; otherwise there is a warning, and the
unsaved edits have to be saved first.

## Admin API

HTTP/1.1 on the same address, version 1 under `/api/v1/`. Every request to `/api/*` must carry an
`Authorization` header: `Bearer <token>` or, with `admin.users`, `Basic` or the `Bearer` of a session
(see [Login](#login));
the `Host` header must be the listener's address, `localhost` or a loopback address with another
port (as an SSH tunnel `ssh -L 8080:127.0.0.1:9090` passes it), but not a name that merely points
to loopback; `Origin`, if present, must be `http://` with the same `Host`. The page `/` opened by
a foreign name answers with the `ssh -L` command that reaches it.

The OpenAPI 3.1 description is [`admin-api.json`](admin-api.json): resources, request bodies,
response fields. Within a version, fields may be added to responses; a change that breaks clients
gets `/api/v2/`. A request without a version (`/api/state` and the other pre-version-1 paths) is
a `404` with a hint about `/api/v1/`. Until 1.0 the API is considered unstable: the version
protects against unnoticed breakage, but does not promise that `v1` will live long.

Reading is split into separate resources so that a client does not pull everything for the sake
of one field (the dashboard polls the live resources every 2 seconds, and `config` only when
`revision` changes):

| Request | What it returns |
|---|---|
| `GET /api/v1/status` | `api` (the API version, `1`), `version` (the build, as `ours version`), `revision`, `modules` — modules with their own requests, `can_rollback`, `can_save`, `saved`; `started_ms`; `admin` — `mode` (`users` or `token`) and the address `listen` in use; `confirm` — until when an apply [on trial](#applying-on-trial) waits (`until_ms`), or `null`; `file_error` — why the file was not taken when it was last read again (`path`, `line`, `column`, `message`), or `null`; `adblock` — the `adblock` module's own summary, or `null`; `summary` — what every page shows: `total_live`, `shown` (connections in `connections`), `omitted`, `up` and `down` (bytes of every tracked connection so far, the closed ones included), `errors` (`ERROR` records of the last hour); `groups` and `outbounds` as their own requests give them |
| `GET /api/v1/config` | `revision`, `source` (YAML), `config` (what the modules decoded), `objects` (where each object is written), `graph` (components and dependencies) |
| `GET /api/v1/connections` | `connections` — live ones, the last 256 finished and besides them the last 256 that failed, `total_live`, `omitted`; a connection's `user` is who signed in to the inbound or the name of the WireGuard peer, `blame` who refused or failed it, `state` is a code (`routing`, `dialing`, `active`, `closed`, `rejected`, `failed`, `error`), `reason` the cause (the refusal method, what rejected it, the error text), `started_ms` the start (Unix, ms) |
| `GET /api/v1/groups` | Groups: members, the choice for TCP/UDP (`tcp`/`udp` the best, `chosen` all taken with `pick` above 1), probe delays; `pending` — members being probed now, `probed_ms` — when the last probe ended, `gone` — the member chosen by hand that is no longer there |
| `GET /api/v1/outbounds` | Outbounds and endpoints with a state of their own, `tag`, `kind`, `status`; a WireGuard endpoint gives `mode`, `interface`, `mtu` and `peers`: `public_key`, `endpoint`, `handshake_ms` (the last completed handshake, Unix ms, `null` before one), `tx` and `rx` (bytes of transport datagrams), `name` and `client` (`true` for a peer that comes to us) |
| `GET /api/v1/traffic` | The [traffic history](#traffic-history): `range`, `by`, `bucket` (ms), `stored`, `names`, `series`, `today`, `month`; bytes are `[up, down]` |
| `GET /api/v1/events` | The last 256 log records and up to 256 `WARN` and `ERROR` before them: `id` (grows), `time_ms` (Unix, ms), `level`, `message`; for `rejected by rule[N]` also `yaml`, the rule's place in `route.rules` |
| `GET /api/v1/metrics` | Counters in the Prometheus text format (see below) |
| `GET /api/v1/disk` | `file` — the text of the configuration file as it is now, `path`; one file up to 2 MiB |
| `GET /api/v1/subscriptions` | The state of the subscriptions; `updating` — a download is running, `last` — how many servers the last one `added` and `removed` |
| `GET /api/v1/clients` | Peers of WireGuard endpoints and users of inbounds with links: `enabled`, `online`, `seen_ms`, `up` and `down` since the process started, `connections` |

Actions:

| Request | What it does |
|---|---|
| `POST /api/v1/session`, `POST /api/v1/session/close` | Open and close a session, see [Login](#login); the answer is `token`, `name`, `role` |
| `POST /api/v1/subscriptions/update` | Download the subscriptions now; `{"name": "work"}` for one |
| `POST /api/v1/preview` | `{"revision", "source"}` — check the text and show the changes: `changes` — `change` (`added`, `removed`, `updated`, `dependency` with the changed `causes`); `people` — users and WireGuard peers `added`, `removed` and `cut` (the record is gone or changed; `sessions` is how many connections they have); `admin` — the address and the users of the dashboard `from` and `to`, `null` when they stay |
| `POST /api/v1/apply` | `{"revision", "source", "confirm"?}` — apply the text; with `confirm` (10–600 seconds) [on trial](#applying-on-trial) |
| `POST /api/v1/confirm` | `{}` — keep what was applied on trial; `confirmed` is `false` when nothing waits |
| `POST /api/v1/rollback` | `{"revision"}` — restore the previous configuration |
| `POST /api/v1/reload` | `{"revision"}` — apply the file as it is now, as `SIGHUP` does |
| `POST /api/v1/save` | `{"revision"}` — save the active configuration to the file; `backup` is the name of the copy of the previous text, `null` when the file already held this one |
| `POST /api/v1/select` | `{"revision", "group", "member"}` — the choice in a `manual` group |
| `POST /api/v1/probe` | `{"revision", "group"}` — probe the group now (the answer waits up to 8 seconds, then it is an error; other requests are served meanwhile). `{"group", "wait_ms"}` waits for 100–8000 ms and answers `checked: false` if the probe still goes on |
| `POST /api/v1/close` | `{"revision", "id"}` — close a connection; `{"ids": [...]}` (up to 4096) — those of them still open, `closed` is how many |
| `POST /api/v1/route` | `{"revision", "inbound", "destination", …}` — route check, also by `network`, `source` (an address, the port is optional), `protocol`, `domain`, `client` and `user`: `decision` (`outbound`, `default`, `reject`, `hijack-dns`), `outbound`, the refusal `method` |
| `POST /api/v1/dns` | `{"revision", "name", "type"?, "source"?, "inbound"?}` — where a DNS query would go, as `ours explain --dns` but by the running rules and without a single query: `rule` (`null` for `dns.final`), `trace`, `upstream` (`null` for a refusal), `adblock` — what the filter would decide |
| `POST /api/v1/locate` | `{"source", "path"}` — the `line` and `column` of a key or a list item in the text |
| `POST /api/v1/generate` | `{"for": "reality"}` — new keys, a `short_id` and a `uuid` for a REALITY inbound; nothing is changed or logged |
| `POST /api/v1/edit`, `POST /api/v1/move` | Edit and move an object in the text of the draft |
| `POST /api/v1/draft` | `{"revision", "source", "op", "path", "value"}` — one edit of the draft's text, or `{"revision", "source", "steps": [{"op", "path", …}]}` — up to 100, see [Edits of a draft](#edits-of-a-draft) |
| `POST /api/v1/clients/add` | `{"tag", "name", "host"?}` — a new peer or user. A peer is answered with `formats` (`wg`, `awg`, `qr`, `sing-box`, `xray`) and `private_key`, a user with `links` |
| `POST /api/v1/clients/remove` | `{"tag", "client"}` — remove a client by name, a peer also by its public key |
| `POST /api/v1/clients/enable` | `{"tag", "client", "enabled"}` — turn a client off, keeping its record, or on again |
| `POST /api/v1/clients/rekey` | `{"tag", "client", "host"?}` — new keys; the answer is that of `add` |
| `POST /api/v1/clients/dns` | `{"tag", "dns"}` — the resolvers written into the configurations of an endpoint's clients; empty or `null` for none |
| `POST /api/v1/clients/export` | `{"tag", "name", "host"?, "private_key"?}` — a peer's configurations, without the private key unless it is given; for an inbound `{"tag", "name"?, "host"?}` — `links` (link, QR) and `subscription`; without `tag` all links of the client `name` |
| `GET /api/v1/<module>/…`, `POST /api/v1/<module>/…` | Requests of a module; the list of modules with an API is `modules` in `/api/v1/status` |

Answers of `clients/*` that change something also have `warnings`, `revision` and `saved` (the files
hold what runs); `remove`, `enable` and `rekey` tell the `sessions` the client had there and how many
connections were `closed` in all: a change of a peer rebuilds its endpoint and closes those of the
others too.

Requests of the `adblock` module (without `revision`):

| Request | What it does |
|---|---|
| `GET /api/v1/adblock/status` | State: whether it is on, pause, lists (rules, memory, update, error, warnings), clients, settings |
| `GET /api/v1/adblock/summary` | Whether the filter works: `enabled`, `active`, `no_dns`, `stopped`, `paused_until`, `loaded` of `total` lists |
| `GET /api/v1/adblock/stats?period=86400` | Statistics for a period in seconds |
| `GET /api/v1/adblock/log?limit=&search=&result=&client=` | The log, newest first, up to 5000; `result` is `blocked`, `allowed`, `rewritten`, `not_checked`, …; `matched` — how many pass the filters, an entry's `reason` — why it was not checked |
| `POST /api/v1/adblock/pause` | `{"minutes": 10}`; `0` lifts the pause |
| `POST /api/v1/adblock/stop` | `{"stopped": true}` — do not filter until the process restarts; `false` — filter again |
| `POST /api/v1/adblock/update` | Download or reread the lists now; `{"name": "oisd"}` for one, `{"kind": "block"}` or `"allow"` for a kind; `started` — how many were set going |
| `POST /api/v1/adblock/check` | `{"domain", "qtype"?, "client"?, "profile"?}` — what the rules would decide; `domain` may be a URL, `client` an address or a name |
| `POST /api/v1/adblock/rule` | `{"text"}` — what is wrong with a line as a rule: `problem`, `what`, `comment`; nothing is changed |
| `POST /api/v1/adblock/clear_stats` | Clear the statistics and the log, in memory and on disk |

- Every `POST` except updating subscriptions, `clients/*`, `session`, `confirm`, `locate`,
  `generate`, `probe` with `wait_ms`, `close` with `ids` and module requests carries the string
  `revision` from `/api/v1/status` or `/api/v1/config`. If the configuration has changed since,
  the answer is 409: refresh the state and retry. `clients/remove`, `enable` and `rekey` take it
  too: a user without a name goes by its place in the list (`user2`), and by a former `revision` it
  is not looked for.
- Applying, rolling back and external reloads change the revision; a choice in a group and
  probes do not. The revisions of a restarted process differ from those of the one before.
- Errors are returned as `{"error": "…"}`: 404 is an unknown request, 409 a revision conflict,
  400 everything else; 401 means the token or the name and password are missing or did not match;
  403 is `Host`, `Origin`, or the `metrics` role outside metrics; 413 a body larger than 2 MiB;
  503 the queue or the number of connections is exhausted.
- An answer longer than 1 KiB is compressed with gzip for a client that asks for it in
  `Accept-Encoding`.
- Limits: headers up to 16 KiB, a body up to 2 MiB, up to 32 simultaneous connections (beyond that
  the answer is `503`), a queue of 16 requests, 5 seconds to send a request (the check of a name
  and password not counted, `408` after them) and 15 to take the answer. A client that shuts down
  its sending side before the answer (`nc -N`) is taken to have gone, as Go's `net/http` takes it:
  a request still in the queue is not run, and no answer is sent. Requests are executed one
  at a time, in the same loop as `SIGHUP` and `--watch`: applying from the API and reloading from
  disk never interleave. A group probe waits for the network outside this loop.

```sh
TOKEN=4f2c…
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/api/v1/status | jq .revision
curl -s -u admin http://127.0.0.1:9090/api/v1/status | jq .revision   # with admin.users
```

### Applying on trial

`POST /api/v1/apply` with `"confirm": 60` applies the text for 60 seconds. Unless `POST
/api/v1/confirm` comes in time, the process brings the previous configuration back by itself, with
its `admin.listen`, `admin.users` and the sessions opened under them, so a sign-in lost to a mistake
returns. No request is needed for it, and the log gets a warning.

Saving to the file confirms as well. Another apply, a rollback, a change of clients or a reload
from the file ends the trial with the configuration it brings; an update of a subscription does
not. The trial is kept in memory only: a process that restarts reads the file, which still holds
the previous text.

### Edits of a draft

`op` is one of:

- `set` — write `value` at `path`; missing keys are added. With `"short": "url"`, a parent written
  as one value (`oisd: https://…`) first becomes a block with that value under `url`;
- `append` — add `value` to the list at `path`, at the end or before the item `index`;
- `remove` — take away the key or the item at `path` with the comment above it.

`path` is a string (`route.rules[0]`) or a list of keys and item numbers
(`["adblock", "lists", "a.b"]`), the only way to name a key with a dot. A string `value` is YAML text
as is; any other JSON is written as YAML. A list or a mapping in brackets on the way is rewritten as
a block; the rest of the text, comments and `${NAME}` stay as they are. The result is checked once,
after the last step, and an error leaves nothing changed. Nothing is applied.

### Metrics

`GET /api/v1/metrics` returns counters in the Prometheus text format. The process starts counting
only with the Admin API enabled (`--dashboard` or `admin.listen`); without it the counters are not
kept and cost nothing.

| Metric | Labels | What it counts |
|---|---|---|
| `ours_connections` | — | Connections open now |
| `ours_inbound_connections_total` | `inbound` | Connections the inbound passed to routing |
| `ours_inbound_refused_total` | `inbound` | Connections the inbound closed before routing: a failed handshake or authentication, scanners, visitors of the REALITY site |
| `ours_outbound_connections_total` | `outbound` | Connections sent to the outbound |
| `ours_outbound_errors_total` | `outbound` | Connections the outbound could not open |
| `ours_exit_connections_total`, `ours_exit_errors_total` | `outbound` | The same by the outbound that carried the connection: a group's member, while `ours_outbound_*` counts the group |
| `ours_exit_bytes_total` | `outbound`, `direction` (`up`, `down`) | Bytes of connections by the outbound that carried them |
| `ours_user_connections_total` | `user` | Connections of an authenticated user |
| `ours_inbound_bytes_total`, `ours_outbound_bytes_total`, `ours_user_bytes_total` | `inbound`/`outbound`/`user`, `direction` (`up`, `down`) | Bytes of connections |
| `ours_panics_total` | — | Panics; each one is a bug in ours |
| `ours_inbound_rejected_total` | `inbound` | Connections the inbound passed to routing that a rule, the route's final or a veto refused |
| `ours_inbound_errors_total` | `inbound` | Connections the inbound passed to routing that failed before an outbound: a name that did not resolve, a failed sniff, an outbound that is gone |
| `ours_log_lost_total` | — | Log lines that never reached the log: its output refused them or did not keep up |
| `ours_build_info` | `version`, `commit` | Always 1: the build that runs |
| `ours_start_time_seconds` | — | When the process started, Unix seconds: counters begin again after it changes |

- Bytes are added when a connection closes: a long download shows in the counter after it ends,
  and live connections are in `/api/v1/connections`.
- Each thread counts into its own table that nobody else writes; there is no shared lock on the
  connection path.
- The token changes on every start, so for Prometheus create a user with the `metrics` role in
  `admin.users`: its name and password do not change, and it can read nothing but metrics. The
  address is loopback only: Prometheus on the same machine or through `ssh -L`.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: ours
    metrics_path: /api/v1/metrics
    static_configs:
      - targets: ["127.0.0.1:9090"]
    basic_auth:
      username: prometheus
      password_file: /etc/prometheus/ours-password
```

```sh
curl -s -u prometheus http://127.0.0.1:9090/api/v1/metrics
```
