# Changelog

Notable changes of ours, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Versions

ours follows [Semantic Versioning](https://semver.org/). Its public surface is the configuration
format, the command line, the Admin API (`/api/v1/`) and the behaviour on the wire towards
sing-box and Xray; the Rust crates of the workspace are internal and promise nothing.

- Before 1.0 (`0.y.z`), a minor release (`0.2.0`) may break the configuration format, the command
  line or the Admin API; a patch release (`0.1.1`) does not. Every such break is listed here under
  "Changed" or "Removed" with what to write instead, and the configuration format keeps reading
  the previous names with a warning where it can (see
  [docs/usage/migration.md](docs/usage/migration.md)).
- From 1.0, a breaking change of any of them needs a new major version.
- Raising the oldest supported Rust (`rust-version`) is not a breaking change, but it is listed.

## Unreleased

## [0.3.2] - 2026-12-27

0.3.1 was tagged but not released; its changes are here.

### Added

- Dashboard: YAML is coloured wherever it is shown: the editor, an object of the graph, the changes of a
  draft, the file on disk and the examples.

### Changed

- Building from source needs [Bun](https://bun.sh): cargo builds the dashboard with it, and the built
  files are no longer kept in git. Release binaries are as before.
- The oldest supported Rust (`rust-version`) is 1.101.0.
- Release binaries no longer contain paths of the machine they were built on.

### Fixed

- HTTP/2: a stream nobody reads could keep window of the connection that it could not use, and the other
  streams of the connection hung.
- A rule-set updated during a reload could send live packet flows back to the replaced outbound.
- `anytls`: a stream that ended as it was being shut could go without its FIN, and the server kept it.
- HTTP/2: a connection could stop for good once streams nobody reads had used up its window.
- `mux`: an open given up kept its place in the session; an `smux` stream cut off with its connection, or a
  `yamux` one reset, could look complete.
- `vless`: a `packetaddr` request that sent no packet was waited for without a limit.
- `wireguard`: about one rewritten UDP datagram in 65,536 went out with a zero checksum, which IPv6 drops.
- `ws`: early data too long for the path failed the connection.
- `http` and `mixed`: `CONNECT` to a target without a port went to the `Host` header instead.
- DNS over HTTP/3: queries went on to a connection its server was shutting down.
- `fakeip`: a range written with host bits set gave out addresses outside it.
- Downloads: `..` in a relative redirect is resolved.
- Relays could stop using large buffers for good after a burst of traffic between threads.

### Security

- `shadowsocks` 2022: the client took a recorded response to another request; the inbound did not follow a
  reload that added its first user or removed the last one.
- `xhttp` over HTTP/3 on 32-bit systems: one frame from a client could stop the server.
- A panic while reading an `h2mux` session ended the process, not the session.
- YAML with very many keys in one mapping, a subscription's too, took seconds to read.
- `mtproto`: a connection opened ahead of time could lengthen the life of a replayed hello.

## [0.3.0] - 2026-12-25

### Added

- Admin API: `impact` of `preview` says why connections would be closed (`by`, `why`) and where the
  connections in `examples` go.
- Dashboard and Admin API: traffic by client and outbound for a day, a week and a month
  (`GET traffic`), kept in the `cache` directory across restarts.
- Admin API: `connections` say who refused or failed each (`blame`), that a server closed it as one
  that does not take the key (`warning`), the names a DNS flow asked for (`queries`), the revision
  that routed it and the place of each rule in the YAML; `events` have an `id`.
- Groups chosen by hand are probed on request. A chosen member that left its subscription is told
  of in the log and in `groups`, and chosen again once it is back.
- Metrics `ours_exit_connections_total`, `ours_exit_errors_total` and `ours_exit_bytes_total` count
  by the outbound that carried a connection, a group's member rather than the group.
- Dashboard: the page is written anew. It has the traffic history, tunnels, what needs attention, a
  DNS check, forms that add and remove objects of the configuration, and every new request below.
- Dashboard: with `admin.users` the page has a sign-in form and **Sign out** instead of the browser's
  window; it keeps the token of a session (`POST session`), never the password.
- `POST apply` with `confirm` applies a configuration on trial: unless `POST confirm` comes in time,
  the previous one is back by itself, with its address and users of the dashboard.
- Admin API: `draft` takes several edits at once (`steps`) and removes; `locate` gives the place of a
  key; `dns` tells where a DNS query would go; `generate` makes keys for REALITY; `disk` and `reload`
  read the configuration file again; `preview` lists the `people` a change cuts off and how signing in
  to the dashboard changes; `close` takes `ids` and `probe` `wait_ms`.
- Clients of `vless`, `hysteria2` and `tuic` inbounds are added and removed from the dashboard and
  with `ours client`, as WireGuard peers are; the dashboard also gives them new keys. A client may be
  turned off with `enabled: false`, in a `config_file` with `# Enabled = false`. The dashboard shows
  who is online and how much each client moved.
- `endpoints.<name>.wireguard.dns`: the resolvers written into the configurations of its clients.
- Adblock: the dashboard tells whether the filter works and why a query was not checked, checks a
  URL, an internationalized domain or a client by name, and judges a rule before it is added.
- `install.sh` ends with how to turn the dashboard on when the configuration has no `admin`.
- Admin API: `subscriptions` tells whether an update runs (`updating`) and how many servers the last
  one added and removed (`last`).

### Changed

- A reload that makes the rules refuse a live connection (`to: block`) closes it under
  `reroute_changed`; it used to stay. With `reload: keep` it still does.
- Logs: a client's DNS query no upstream answered is a `WARN` with the name, the rule and the
  upstream, once a minute for each; one a DNS rule refuses is an `INFO`. Both were `DEBUG`.
- Admin API: failed connections and `WARN` and `ERROR` events outlive the 256 ordinary ones, a
  group without members is listed, and `errors` of `summary` counts the last hour.
- With `admin.users` the files of the page (`/`, `/app.js`, …) are served without signing in, as they
  were with a token; everything under `/api/` still asks for it.
- Saving from the dashboard first copies the file to `<file>.bak`.
- Admin API: long answers are compressed for a client that accepts gzip.
- Admin API: `active` of `adblock/status` is `false` without a `dns` section, as nothing is filtered
  then, and `clear_stats` empties the query log on disk too.
- `users: []` of `vless` and `anytls` is accepted and lets nobody in.
- An Adblock list with no version yet is tried again after 10, 30 and 60 seconds, was 5 minutes.
- The names of a subscription's servers lose the marks that reorder text, such as U+202E. References
  and saved choices that still have them find their servers.

### Fixed

- The connections that end with a rebuilt `hysteria`, `hysteria2`, `tuic` or `wireguard` are counted
  as closed, not kept.
- `auth_user` matches the UDP flows of the users of a `shadowsocks` inbound.
- `do: options` right before `to: block` with the same `match` is an error that says what to do.
- Admin API: a UDP flow its client ended is `closed`, was `error`.
- `ours explain`, `ours check --fetch` and `ours tools` run next to an `ours` that uses the same
  `cache`: they read it without its lock and write nothing there.
- A subscription whose new servers the configuration refuses keeps the date of the servers in use,
  and its error stays until a download is taken in.
- A subscription asked to update while it downloads is not downloaded twice.
- `--dashboard` with a wrong address is refused before anything starts, with an example.
- Dashboard: long addresses and domains no longer push the tables of the Adblock pages out of
  their cards, and the blocks of the Adblock pages have space between them again.
- WireGuard: a reload that changes one peer keeps the tunnels of the others up. In userspace mode
  they were silent for up to 15 seconds, until each client made a new handshake.
- A reload that failed kept the ports of the new inbounds it had opened: the corrected configuration
  was refused with `address already in use` until a restart.
- `connections` name a group without a usable member once in the `chain`, not twice.
- Admin API: `preview` refuses a wrong `log`, `runtime` or `auto_nft` with its place, as `ours check`
  does, not only `apply`. A request refused before its body is read gets the answer, not a reset
  connection.

### Security

- A user removed from `users`, or given another key, loses access with the reload: the user's
  connections and the sessions of `hysteria`, `hysteria2`, `tuic`, `anytls` and `mux` are closed. The
  client used to keep opening connections through its old session until it reconnected.
- An error in the configuration prints the line of the file on a terminal only. The line may hold a
  password, and under systemd it went to the journal, in a container to its log. If `ours` ever
  refused a configuration there, look for passwords in that log before you share it.

## [0.2.1] - 2026-12-23

### Added

- Dashboard: the logo of ours, and its mark as the tab icon, which follows the light or dark theme.

### Changed

- A TLS connection that has sent its request and waits for the first data gives its buffers back:
  with a `vless` outbound it takes about 28 KiB, was 88.
- Many connections with slow receivers share a budget of large buffers, 64 of a kind on each thread,
  and past it use smaller ones: with 1000 TLS connections moving data at once the process peaks at
  about half the memory, and with the kernel's socket buffers, which then hold more, at a third less.
- `install.sh` offers the UPX build by default only when less than 20 MiB is free, was 32: unpacked,
  it takes 6 to 7 MiB more memory. The question now says so.
- `runtime.shards` left automatic follows the CPU quota of the cgroup (`cpu.max`), not only the CPUs
  allowed: a container with one CPU of a 32-CPU host starts 2 shards, not 32.

### Fixed

- AmneziaWG: a signature (`awg.i1`–`i5`, `I1`–`I5` of a `config_file`) longer than a UDP datagram
  carries, 65507 bytes, is a configuration error that names the field. `ours check` took any
  length, and one such as `<rc 9000000000000000>` stopped the whole process at the first handshake.
- Hysteria 2 inbound: an address whose host has a bracket, a space or a control character in it
  (`[[a]:80`) is refused, as other malformed addresses are; it was taken for a name. The same holds
  for the authority of an HTTP proxy request and the `public_endpoint` of `clients`.
- `ours clients remove` and the Admin API: a peer above the `[Interface]` section of a WireGuard
  `config_file` can be removed; it was refused. In a file with two `PublicKey` lines in one `[Peer]`,
  the peer removed is the one the endpoint runs with, not another that has the key first.

### Security

- `http` outbound: a destination name with a space or a control character is refused. A client of
  another inbound, such as `socks`, could put a line break in the name and add headers of its own
  to the `CONNECT` request sent to the upstream proxy. The `socks` outbound with `version: 4a`
  refuses a NUL in the name, which ended it early.

## [0.2.0] - 2026-12-23

### Added

- `trusted_proxies` in the `ws`, `httpupgrade`, `http`, `grpc` and `xhttp` transport blocks: the
  addresses and prefixes of the reverse proxies or CDN in front of a server whose
  `X-Forwarded-For` names the client (see
  [docs/usage/transports/README.md](docs/usage/transports/README.md#client-address-behind-a-proxy)).
- A value written exactly as `${NAME}` is the environment variable `NAME`, so secrets can stay out
  of the file: `password: ${SS_PASSWORD}`. Only the configuration's own text; servers of
  subscriptions are taken as written. Under systemd, set the variables in a drop-in
  (`Environment=` or `EnvironmentFile=`); on OpenWrt, in `/etc/ours/env` (see
  [docs/usage/install.md](docs/usage/install.md#on-openwrt)).
- `ours generate tls-keypair <server_name> [--months N]`: a key and a self-signed certificate for a
  server's `tls` (ECDSA P-256; sing-box makes RSA 2048).
- `ours check` warns of what the host will refuse at run time: an `interface` the host lacks, an
  `interface` or `fwmark` of DNS upstreams, `route.dial` and endpoints without the capability, a
  WireGuard endpoint without `CAP_NET_ADMIN`.
- `ours explain --user <name>` and `--resolved <ip>[,…]`: the user for `auth_user`, and the
  addresses a `resolve` action would find.
- Metrics: `ours_inbound_rejected_total`, `ours_inbound_errors_total`, `ours_log_lost_total`,
  `ours_build_info`, `ours_start_time_seconds`.
- The JSON log has the fields `id` (of the connection) and `component`.
- Admin API: `HEAD` is answered as `GET` without the body; `/api/v1/status` has `now_ms`; a browser
  refused at `/` gets a page saying why. The dashboard has a sign-out button and works from the
  keyboard.
- Releases carry `ours.service` and `ours.init`, listed in `SHA256SUMS`, and build provenance
  attestations; they are built `--locked`, dated by their commit.
- `install.sh --force`: install even if the new binary rejects the existing configuration.

### Changed

- **Breaking:** a value that is exactly `${NAME}` is taken from the environment, and a variable
  that is not set is an error; it was the text itself, as sing-box takes it. Such a value can no
  longer be written literally. The dashboard and the Admin API take only the variables the running
  configuration already takes.
- **Breaking:** a transport server takes the client's address from `X-Forwarded-For` only when the
  peer is trusted: listed in `trusted_proxies`, or on loopback when the list is empty. Behind a
  CDN, list its networks, or the source is the CDN's address. Of several addresses the rightmost
  untrusted one is taken, not the leftmost the client may forge. `ws` and `xhttp` now read the
  header too.
- **Breaking:** `http_clients.<name>.tls` (and an `http_client` written in place in a rule-set) is
  the outbound `tls` block and is checked as one: `sni`, `utls`, `ktls` and `fragment` now take
  effect, and sing-box's flat names, which were ignored, are an error. Write `sni` for
  `server_name`, `ktls: {tx: true}` for `kernel_tx`, and so on, as the error says.
- **Breaking:** `http_clients` take only `detour` of the dial options: sing-box's `bind_interface`,
  `connect_timeout`, `domain_resolver` and the others, which loaded and then failed the rule-set's
  download, are an error when the configuration loads. Remove them, or set `detour` to an outbound
  whose `dial` has them.
- **Breaking:** `ntp.dial` reads the outbound `dial` block: the blocks `tcp`, `bind`, `interfaces`
  work, and sing-box's flat names (`tcp_fast_open`, `inet4_bind_address`, `udp_fragment` …) are an
  error. Write `tcp: {fast_open: true}`, `bind: {inet4: …}`, `udp: {fragment: true}` and so on, as
  the error says.
- **Breaking:** `disable_tcp_keep_alive` in the `tcp` block of `dial` and `listener` is an error.
  Write `keep_alive: false`.
- **Breaking:** `detour` and sing-box's flat dial names (`bind_interface`, `routing_mark`,
  `tcp_fast_open` …) beside the kind of a DNS upstream are an error. Write `via: <outbound>`, and
  the others in the upstream's `dial` block: `dial: {interface: eth1}`.
- **Breaking:** `handshake` of a `shadowtls` inbound takes `server`, `dial` and `by_sni` only;
  sing-box's flat dial names beside `server` (`tcp_fast_open`, `inet4_bind_address`,
  `network_strategy` …) are an error. Write them in the `dial` block:
  `dial: {tcp: {fast_open: true}}`.
- **Breaking:** `subscriptions.<name>.update` shorter than `1m` is an error. Write `1m` or more.
- **Breaking:** the servers of a Clash subscription no longer set what belongs to the host:
  `interface-name`, `routing-mark` and paths to certificates and keys (`ca`, `certificate`,
  `private-key`) are ignored; certificates and keys written out as PEM are taken. Set `dial` and
  `tls` in the subscription's `patch`.
- **Breaking:** errors where a value was taken silently: a hysteria `up_mbps`/`down_mbps` out of
  range (a negative one in hysteria2 was `0`), `masquerade.string.status_code` outside 100–599, an
  unknown key in `obfs.salamander`, a WireGuard `Endpoint` with an unpaired bracket, a space, an
  empty host or port 0, a peer's byte tag that is not hex, an `.srs` rule-set of an unknown
  `network_type`, a `listener.tcp.congestion` of a QUIC inbound that the kernel lacks. Write a
  value in range, or remove the key.
- **Breaking:** a WireGuard peer `public_key` of low order (such as `AAAA…=`, all zeros) is a load
  error: such a key is no peer's. Write the peer's real public key.
- **Breaking:** inbounds whose `detour` lead back to each other are an error: a connection went
  around without end. Remove one of the `detour`.
- **Breaking:** `ours check --view` with `--diff` or `--fetch` is an error; a configuration file
  over 64 MiB is refused; `ours generate rand` without a length exits with 1.
- **Breaking:** the configuration as decoded (`ours check --view`, `GET /api/v1/config`) uses the
  native names and blocks: `tls`, `dial`, an inbound's `listener`, `route.dial`, `quic`, `hop`,
  `obfs`, `encryption`, `idle_session`, the `xhttp` blocks, a rule's `options`, a group's `members`
  and a DNS server's `dial`.
- The deprecated `session_per_shard` and `share_session` of the `http` and `grpc` transports no
  longer have any effect: a configuration with them still loads, with a warning; write
  `session_mode: per_shard` or `session_mode: shared` instead.
- XHTTP over HTTP/3 is told from TCP when ports are compared: it may stand beside a TCP inbound on
  the same port, and beside hysteria2 or TUIC it is refused by `ours check` (only the start failed).
- An XHTTP server gives one client address (an IPv6 /64) at most an eighth of its waiting sessions
  and of its upload budget. Behind a trusted proxy the address is the client's, not the proxy's.
  The upload share holds only until the inbound authenticates the client, so users behind one
  NAT are not held to it.
- `ours check --view` hides every `path` (of a transport or a file) and gRPC `service_name` unless
  `--secrets` is given: a transport's path lets a prober find the server.
- `domain`, `domain_suffix` and `domain_keyword` values of rules are taken in lower case, beyond
  ASCII too (in sing-box one with capitals never matches); the DNS cache, fake-ip and the cache of
  rejected answers (`rdrc`) take names in any case as one, and an answer from the cache comes in the
  case it was asked in. Rejections cached before the upgrade under a name with capitals are not
  found and expire.
- A server of a subscription that the configuration does not build with is left out with a warning
  (`dropped`) instead of failing the load. Of groups that describe each other in a loop, one member
  is left out, not both.
- New bounds: an outbound has 60 s to open a connection or a UDP flow, its handshake included; a
  mux client 15 s to open a session, a mux or Trojan mux stream 60 s to name its target, a yamux or
  h2mux session up to 1024 streams; an AnyTLS session up to 1024 streams and 1 MiB of unsent
  answers; a rule-set download 300 s, an `.srs` unpacking to at most 64 MiB; a negative DNS answer
  is cached at most 3 h; a tproxy UDP flow keeps up to 64 reply sockets; the defragmenter of a QUIC
  proxy holds up to 1024 packets and 4 MiB per connection; a WireGuard source takes at most a
  quarter of the NAT ports; unauthenticated XHTTP clients share half the places for packets; VLESS
  Encryption remembers 2^20 resumptions across tickets; a TLS client refuses a compressed
  certificate over 256 KiB. Bounded too are the QUIC handshakes in progress, by `max_handshakes`,
  the replies a mux client leaves unread and what the hysteria2 `masquerade` holds for one
  connection. Shadowsocks 2022 UDP keeps up to 65536 sessions per socket (was 1024).
- TLS inbounds (TCP and QUIC) answer with Go's server flight: Go's order of extensions, a record per
  handshake message, the cipher suite and the key exchange group chosen as Go chooses (a
  post-quantum one first, then one the client sent a share for), one session ticket instead of two,
  over TCP sent before the client's Finished unless a client certificate is asked for.
  TCP inbounds resume by tickets only, without TLS 1.2 session IDs; as in Go, a new ticket key comes
  every day and a ticket resumes for 7 days, across a certificate reload too. A client whose first
  suite Go knows is CBC, RC4, 3DES or RSA key exchange GCM gets ChaCha20 first, as from Go. Tickets
  issued before the upgrade are not accepted: each client makes one full handshake. Clients without
  `utls` also send a record per handshake message.
- QUIC connections look like quic-go's: Go's hello (except hysteria2 with the Chrome parrot and
  TUIC with `zero_rtt_handshake`), 1280-byte Initial datagrams and `min_mtu` 1280, so a path with
  an MTU below about 1310 no longer works; server connection IDs of 4 bytes, none from clients;
  no ALPN when the options name none. **DoQ, DoH3, hysteria2 and XHTTP over HTTP/3 no longer
  resume sessions or send 0-RTT**; TUIC's `zero_rtt_handshake` still does.
- QUIC receive windows start at 2 MiB per stream and 3 MiB per connection (were 512 KiB and
  1 MiB), hysteria and hysteria2 at 8 and 20 MiB at once, and a window set in `quic` at once: more
  memory per connection when the reader lags, as in sing-box. On a router with little memory, set
  smaller windows in `quic`.
- HTTP/2 clients (`http`, `grpc`, `xhttp` transports) open connections as Go does: windows of
  4 MiB per stream and 1 GiB per connection, 16 KiB frames, Go's order of request fields and HPACK
  encoding, `:scheme: http` without TLS.
- `utls` clients resume sessions by tickets (not `firefox`, REALITY or ShadowTLS v3): a second
  connection to a name gets no certificate and is verified by the first. `safari` is Safari 26.3
  (with X25519MLKEM768), was 16.0.
- As in grpc-go, a `grpc` server over TLS closes a connection that agreed on no ALPN protocol. As
  in Go, an HTTP/2 server finishes the TLS handshake with a client that offers only `http/1.1`.
- The REALITY server dials its site through its `dial` block and the `dns` section; a ClientHello
  with an empty handshake record goes to the site. A visitor passed to the site is let go after
  5 min idle and when the inbound closes, no longer 60 s after accept.
- WireGuard peers' names are resolved through the `dns` section; a name that does not resolve is
  no longer a load error, the peer waits for it.
- ShadowTLS: a stranger passed to the site is let go after 5 min idle and when the inbound closes
  (with v2, once the site has answered it, no longer 60 s after accept); the handshake deadline
  holds until the client is known; v3 without SNI goes to the site; with v2 it sees the site close
  when the site does; what it sent right after its hello goes to the site, not back to it.
- HTTP/1 of the `ws`, `httpupgrade` and `xhttp` transports and of the decoy answers as Go's server:
  `HEAD` without a length, `OPTIONS *`, absolute and authority targets, `505` for HTTP/2 and later,
  a request with several faults gets the answer Go gives first, `Content-Length: +N` or one of 2^63
  and more, a target with a port that is no number, a control character or `%+1` is `400`, a folded
  field is read, a space in a field's name has its own `400`, `Expect` other than `100-continue` is
  `417`, a kept HTTP/1.0 connection is announced, a refused `CONNECT` ends the connection. The `ws`
  client reads a response head of up to 64 KiB (was 1 MiB) whose status line is exactly `HTTP/1.1`.
- `ws` answers the peer's close frame when its own side shuts down, so data still flows the other
  way; with sing-box and Xray it closes as before.
- The user name of a SOCKS4 request counts, for `auth_user` and metrics, only with `users` set.
- Subscriptions and rule-set downloads: a redirect to another host or from https to http carries
  only `User-Agent`; `max_concurrent_streams` bounds the streams; a rule-set answered `304` is not
  written again.
- `certificate.store: mozilla` has 113 roots (was 173: only those trusted for servers, without the
  expired), `chrome` 95 (was 107), taken from known revisions. `system`, the default, is unchanged.
- A reload closes the connections still reading their first request on an inbound it removes; a
  signal during start or reload stops the process at once; a failed start or reload removes the
  cache directory it made; `max_handshakes` counts a connection once it is accepted.
- `auto_nft` forgets the flows it newly captures at start too, not only on a reload: a connection
  that went past the proxy before goes to it from its next packet, and breaks. Not with
  `reload: {connections: keep}`, nor a flow to the host itself; without `nf_conntrack_netlink` a
  warning instead of a failed next update.
- `tun` sends UDP replies without DF; `ours clean` removes the redirect table even when OpenWrt's
  `fw4 reload` fails.
- WireGuard in kernel mode refuses to start on an interface of the same name it did not make,
  instead of deleting it, and `ours clean` removes one a dead process left.
- The Admin API answers a connection that sends no request in 5 s with `408` (was 15 s and a
  close), not counting the check of a name and password; a request whose client left is not run;
  a query string on its own paths is ignored; control characters in connections' destinations are
  escaped; a UDP connection that failed is `failed` (was `error`) and a TCP one has its reason; an
  apply with `runtime.cpus` the host cannot run is refused with `400`.
- Logs: a destination refusing a `direct` connection and NXDOMAIN are `INFO` (were `ERROR`);
  bidirectional control characters are escaped; under journald lines carry `<N>` priorities, and
  timestamps are left out only when stderr is the journal itself; DNS authority records are at
  `debug`; a rule-set URL is logged without its query.
- The systemd unit keeps the process to the capabilities a proxy needs, with `/usr`, `/boot`,
  `/home` and `/etc` read-only but the configuration directory, a `/tmp` of its own, and files
  readable by root only. A configuration that writes elsewhere under `/etc` or `/home` needs that
  path in `ReadWritePaths=`, and `netns` needs `CAP_SYS_ADMIN`: add them in a drop-in
  (`systemctl edit ours`), which updates keep; the installer adds the one for `netns` itself (see
  [docs/usage/install.md](docs/usage/install.md#running-as-a-service)).
- `install.sh` checks an update against the configuration, in the environment of the running
  service, and replaces nothing if it is refused; it installs the service files of the release
  being installed, and writes a new configuration readable by root only. It stops before an update
  that would drop variables written into the init script or the unit itself (`--force` drops them
  and keeps a copy of the file), and before a version that does not read an existing
  `/etc/ours/env`; interrupted or out of space before it replaces the binary, it changes nothing,
  and unable to replace the service file after it, it says so; a masked unit stops it; on OpenWrt a
  service that does not keep running after the update is an error.
- The files of `examples/` are named for what they hold.
- Trojan UDP queues up to 1 MiB of packets per connection and stops reading at 256 KiB (was a soft
  1 MiB, with no hard bound); UDP over TCP queues and batches as sing-mux does and reads 64 KiB at a
  time.

### Fixed

- WireGuard with an `mtu` that is not a multiple of 16 is no longer ten times slower: in 0.1.2 and
  0.1.3 all but the last packet of each batch it sent was cut wrong and dropped by the peer. It
  concerns an `mtu` set explicitly, such as 1420 or 1412; the default, 1408, was not affected.
- A panic while a stream of a transport or mux, or a connection handed over by a `detour`, was
  served stopped the whole process; it ends that connection only. Their first request has a
  deadline too.
- Servers of a subscription that did not build replaced the working ones and the cache file, so that
  every later reload and the next start failed.
- A renewed certificate file is taken by QUIC inbounds without a restart, as by TCP ones.
- `ours check --view` and the Admin API hide secrets they showed: values on several lines, keys of
  VLESS Encryption, headers and `hwid` of subscriptions.
- `ours` ends quietly instead of panicking when the reader of its output leaves early
  (`ours version | head -1`).
- An HTTP inbound refusing with `407` keeps the connection it announces as kept, and a request
  without a length has no body to read past.
- A write to stdout that fails otherwise than by a closed pipe is `FATAL write output: …` with
  exit code 1 (was a panic or a silent 0); `ours client add` prints the key before saving the peer.
- kTLS: a TLS 1.3 key update the peer asks for on a connection the kernel reads is answered.
- The HTTP proxy refuses signed lengths, also beside `chunked`, and in chunked bodies, both ways,
  what XHTTP and the HTTP client refuse (below), a bare LF among it.
- A SOCKS reply a write took only part of is resumed; a hysteria2 connection whose login failed is
  closed; a VLESS mux END is sent when the queue is full.
- XHTTP over HTTP/1.1 and the HTTP client frame bodies as Go does. Both refuse a signed
  `Content-Length` and, in chunked bodies, signed sizes, sizes over 16 digits, a bare LF, a stray
  CR, malformed trailers, lines and trailers over 4 KiB and framing out of proportion to the data;
  both ignore `Transfer-Encoding` in an HTTP/1.0 head. The client also refuses a space before a
  chunk extension, repeated lengths that differ and a transfer coding other than one `chunked`;
  a wrong length is refused beside `chunked` and in a response without a body too.
  XHTTP no longer drops a request with a length repeated alike, answers `400` to one with a length
  beside `chunked` before closing the connection (it closed without an answer), and closes the
  connection after a packet sent over HTTP/1.0 or with `Connection: close`. A peer that does not
  finish the body of a refused request is disconnected at the handshake timeout.
- The HTTP proxy closes the client's connection after a request with `Transfer-Encoding` beside
  `Content-Length` or over HTTP/1.0. A response without a length reaches an HTTP/1.1 client, in
  chunks; it was cut off as malformed. A response that cannot be read or framed is answered with
  `502`.
- The HTTP proxy passes on what an origin answered before it closed with the request's body unread
  (`413` and the like); the answer was usually lost. A destination that cannot be reached is
  answered with `502`, where the connection was closed without an answer; one a rule blocks still
  is. `400` and `407` no longer wait for the request's body, nor are they lost when much of it is
  on its way; the body is then skipped for up to 60 s while no pause in it is over 5 s, and one
  behind `Expect: 100-continue` ends the connection. `1xx` responses do not go to HTTP/1.0 clients;
  a `101` nobody asked for is a `502`; the answer to a `HEAD` gets no `Content-Length: 0` of our
  own; `POST`, `PUT` and `PATCH` without a body go with one.
- Values of HTTP/1 header fields are bytes, as in Go: those outside UTF-8 (`filename="\xe9"`,
  `Cookie`) pass the HTTP proxy unchanged, and neither the transports' servers nor the HTTP client
  and outbound refuse them. A path outside UTF-8 is `404`, not `400`. Configured header values
  outside ASCII are sent; they went out empty.
- Header fields of HTTP/1 are trimmed of spaces and tabs only and refused with other control
  characters, as Go does. In responses the HTTP client and the HTTP proxy read, a space before the
  colon no longer makes `Transfer-Encoding` or `Content-Length` count, and a folded line continues
  the field before it.
- The body of a CORS preflight to an XHTTP server over HTTP/1.1 was read as the next request, which
  behind a proxy sharing connections between clients allowed request smuggling. It is skipped up to
  256 KiB; a longer or a chunked one closes the connection. The connection is also closed after a
  refused HTTP/1.0 request with `Transfer-Encoding`, by any HTTP transport.
- TLS and QUIC inbounds with `client_auth` check a resuming client's certificate again: one that
  has expired no longer lets the client in for as long as it keeps resuming.
- An XHTTP client reusing a connection reports a failed download leg as an error instead of dialing
  a new connection unnoticed.
- ShadowTLS v2 outbound: a session ticket the handshake server sends right after the handshake is no
  longer taken for data, which broke the connection now and then. The ticket is kept, so the next
  ClientHello may resume with it, as a browser's does (sing-box never resumes).
- ShadowTLS v2 inbound: a client is no longer taken for a stranger when the handshake server
  sent several pieces after the handshake, or the network cut one of them.
- DNS: the legacy mode blocks before asking the upstream; a UDP socket no answer comes on (a NAT
  or proxy session expired without an ICMP error) is reopened.
- DNS: a UDP query left unanswered is sent again, where one lost datagram cost the whole timeout; A
  and AAAA asked side by side of a server behind a `detour` are no longer taken for a loop; a clock
  behind the last run's, as on a router before NTP, no longer keeps cached answers past their TTL.
- A domain rule matches a name written with the final dot (`example.com.`); an AdGuard rule of many
  `*` no longer takes exponential time.
- WireGuard drops data of a session older than 180 s (`REJECT_AFTER_TIME`) and no longer
  starts handshakes towards a silent peer with nothing to send.
- With ours on both ends, one direction of a smux or AnyTLS stream goes on after the other has
  ended (its data was lost), and so does a Shadowsocks connection closed one way between chunks.
- Hysteria2: a stream whose first bytes were lost no longer holds up the streams after it.
- An HTTP/2 connection that stopped answering is found by a ping and dropped; it stayed in the pool
  and took every request until TCP gave up.
- A tproxy connection or packet to the inbound's own port is dropped; it came back without end.
- The text log escapes control characters, with which a name from the network could forge a line. A
  log nobody reads, such as a full pipe, no longer stops traffic: lines are dropped and counted.
- `auto_nft` starts on a kernel with IPv6 off (`ipv6.disable=1`); `ours clean` for a configuration
  without `tun` leaves the routing rules of others alone; on OpenWrt a stop has 15 s before the
  process is killed (was 5 s, in which it could not close its connections).
- A watched file replaced through a symbolic link, as Kubernetes mounts Secrets, is reloaded.
- `ours client add` adds to an endpoint whose list of peers is empty and written inline
  (`peers: []`).
- Adblock: a pause longer than a week is refused; a huge number of minutes overflowed.
- UDP over VLESS, Trojan, sing-mux and UDP over TCP lets go of what it sent while more is queued:
  on a saturated stream the send buffer grew with all the traffic past the queue's limit. An idle
  flow gives back the memory a burst took, and its 64 KiB read buffer, instead of keeping them
  until it closes.
- A group's prober is tried again after a failed start; a sticky group forgets only its oldest
  choice when full.
- `ours client remove` and `add`, and the dashboard's edits, no longer break or refuse a list whose
  `-` stand in the column of their key, a comment right after a `-`, and values in brackets over
  several lines; comments between peers and CRLF line ends stay, and a name such as `true` or
  `0x1F` is written so that it reads back. `ours client` leaves the file as it was when the edited
  configuration would not load.

## [0.1.3] - 2026-12-20

### Added

- Dashboard: a Filters menu on the connections list (network, protocol, inbound, outbound, failed
  only); DNS queries are hidden by default.

### Changed

- The rules added for a DNS listener sniff first: only what is recognized as a DNS query goes to
  `hijack-dns`, anything else is blocked.
- Fake-ip answers take the `rewrite_ttl` of the rules' `options`, as real answers do.

### Fixed

- OpenWrt: stopping the service waits for the instance to exit before cleaning up after it.

## [0.1.2] - 2026-12-19

### Added

- Dashboard: the state of WireGuard peers (last handshake, traffic); endpoints are drawn as
  exits in the graph.

### Changed

- The oldest supported Rust (`rust-version`) is 1.100.1.
- `domain_keyword` rules are matched with Aho-Corasick: one pass however many keywords there are.
- Dashboard: each list is fetched only on the page that shows it.

### Fixed

- WireGuard: padding goes no further than the MTU.
- OpenWrt: procd gets both `nofile` limits; auto-nft names the conntrack module it needs.

### Removed

- `allocator.kind: mimalloc` in `build.toml` and `dist/build.py`: use `jemalloc` or `system`.

## [0.1.1] - 2026-12-09

### Changed

- WireGuard: a peer given by domain is looked up again whenever a handshake starts, so an
  address change (DDNS) is picked up without a reload.
- yamux grows the windows of busy streams within a memory budget.

## [0.1.0] - 2026-12-02

### Added

- Linux proxy platform speaking the protocols of sing-box and Xray: VLESS (Vision, REALITY,
  XUDP, mux.cool, VLESS Encryption), Trojan, Shadowsocks (AEAD and 2022), Hysteria and
  Hysteria 2, TUIC v5, AnyTLS, ShadowTLS v1–v3, WireGuard, SOCKS, HTTP, mixed, direct; TPROXY,
  redirect and TUN for transparent proxying.
- `mtproto` inbound: the Telegram proxy (MTProxy) with `ee` secrets behind fake TLS, reaching
  the datacenters directly over IPv4 or IPv6 through any outbound, with `fallbacks` for strangers.
- Transports WebSocket, gRPC, HTTP, HTTPUpgrade and XHTTP; sing-mux multiplexing.
- Own TLS 1.3 stack with browser fingerprints for uTLS and REALITY.
- Routing and DNS rules, rule sets, groups, subscriptions, the dashboard and the Admin API.
- The YAML configuration format, version 1.
- Build profiles: `build.toml` and `dist/build.py`; the inbound and outbound of a protocol build
  separately (`<protocol>-inbound`, `<protocol>-outbound`).
- The dashboard in English: a language switch next to the theme one.
- The dashboard on SolidJS: one layout for every section, centred on a wide screen, with a
  tab bar at the bottom on a phone.
- Oldest supported Rust: 1.99.
- Release binaries for x86_64 and aarch64 (static musl, plain and UPX-packed) built from
  `build.toml` by a GitHub Actions workflow that a fork can run for its own feature set.

### Removed

- Shadowsocks `aes-192-gcm`: a configuration with it fails with `unsupported method`; use
  `aes-128-gcm`, `aes-256-gcm` or a 2022 method.
