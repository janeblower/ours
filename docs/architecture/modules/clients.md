English | [Русский](../../ru/architecture/modules/clients.md)

# `clients`

The host's clients: WireGuard peers (keys, a tunnel address, the peer entry) with their
configuration in client formats, and the users of the `vless`, `hysteria2`, `tuic` inbounds with their links
and a subscription. They are added, removed, disabled and given new keys here. It works on top of the loaded configuration and does not live with the instance: it is
called by the Admin API (`/api/v1/clients…`) and `ours client` ([CLI](../../usage/cli.md#ours-client)).

| | |
|---|---|
| Crate | `ours-mod-clients`, `modules/config/clients` |
| Binary feature | `clients` (in `default`, enables `wireguard`) |
| Crate features | none |

## `requires`

`wireguard`: the endpoint's options (`WireGuardEndpointOptions`, already merged with `config_file`), parsing
and writing the `wg`/`awg` file (`conf`).

## `provides`

Nothing: the module is functions over `Config` that the binary takes (`app/ours/src/clients.rs`).

## Dependencies

`ours-mod-wireguard`, `ours-wireguard` (keys: `keys::generate` — like `wg genkey`,
`keys::random` — the PSK), `ours-net-info` (`wan` — the address for `auto`), `ours-native-config`
(`runtime` — the view of inbounds; `fragment`/`replace` — editing YAML), `ours-yaml` (an item written on
one line), `rustix` (`access`), `x25519-dalek` (the REALITY public
key from the private one), `base64`, `qrcodegen` (QR, without dependencies).

## Design

- `src/lib.rs` — `list`, `add`, `remove`, `enable`, `rekey`, `set_dns`, `export`, `reality` (the keys of a new
  REALITY inbound); the answer is `Reply { value, change, warnings }`,
  `Change::File` (a new `config_file` text, and the one it replaces) or `Change::Source` (new YAML); no change
  when the state is already the one asked for. `persist`
  writes through a temporary file in the same directory and `rename`, keeping the permissions. `check_writable`:
  the file is opened for appending and a probe file is created in the directory; otherwise changing
  clients is the error "not writable … disabled". `list`, which the dashboard asks for every two seconds, checks
  only the permissions (`access`) and writes nothing.
- What is given out is worked out before the change: without a server address or a link nothing is changed.
- Where a peer is stored. With `config_file` — a `[Peer]` section of the file
  (`conf::append_peer`, `remove_peer`, `rekey_peer`, `enable_peer`; the rest of the text byte for byte). The file is
  read again first: it may have peers the running configuration does not. Without it
  — in the YAML, by the same mechanism as an edit in the dashboard (`src/edit.rs`: `fragment` + `replace` from
  `native-config`, comments outside the edited item stay intact; an item on one line, `- {name: …}`, becomes a
  block, a whole list on one line is refused). A user is always in the YAML. The Admin API
  applies the new YAML and saves it to the file if the running configuration was saved
  (otherwise a warning: unsaved dashboard edits are not written without asking); a `config_file` whose change could
  not be applied gets its former text back. `ours client`
  writes to the `-c` file. There is no separate state file: a client is an ordinary part of the configuration.
- The client's private key exists only in the answer of `add` and `rekey`; the file and the YAML have the public key and
  the PSK. `export` writes `<PRIVATE_KEY>` instead and gives no QR code; the key passed back to it is checked against the
  peer and only used for that answer.
- `host` is a domain or an IP address: it goes into `.conf` files and links as it is. A private one is a warning.
- A user without a name is `user1`, `user2`, … by its place.
- `src/wg.rs` — the address: in every subnet of the endpoint (one per family, `/31`, `/32`,
  `/127`, `/128` are skipped) the smallest host address that is not the network or broadcast address, not the
  endpoint's address and not inside a peer's `allowed_ips` no wider than the subnet (a peer with `0.0.0.0/0` does not
  take an address); the search is limited to 2^20 addresses. `public_endpoint`: `host:port`, `host` (the port is
  `listen_port`), `auto`/empty — the WAN address, public before private, IPv4 before IPv6;
  a `host` from the request takes the host's place and leaves the port. Formats: `wg` (`wg-quick`), `awg` (`awg-quick`, with the
  endpoint's `awg` parameters and `Ciphers`), `qr` (an SVG of the `.conf`), `sing-box` (an
  `endpoints` element, 1.11+), `xray` (an `outbounds` element). `wg`, `sing-box`, `xray` are unavailable if the
  endpoint has AmneziaWG or `ciphers` lacks `chacha20-poly1305`; the reason is in `unavailable`.
- `src/links.rs` — by the inbound's kind from `ours_native_config::runtime`: `vless://uuid@host:port?…`
  (`security` `reality` with `pbk` from the private key, `sid`, `fp=chrome`; `tls` with `sni`, `alpn`;
  `type` `tcp`/`ws`/`httpupgrade`/`grpc`/`http`/`xhttp` with `path`, `host`, `serviceName`, `mode`;
  `flow`), `hysteria2://password@host:port/?sni&obfs&obfs-password`,
  `tuic://uuid:password@host:port?congestion_control&udp_relay_mode&sni&alpn`; the name is the fragment
  `#user`. The host: from the request, otherwise `tls.sni` (except REALITY), otherwise the WAN address.
  The subscription is the links line by line in base64 (as v2rayN serves and reads it). VLESS Encryption is not
  handed out as a link (the client's string cannot be derived from the server's `decryption`).
- `src/qr.rs` — an SVG as one `path`, a 4-module border, error correction level L (long AWG configurations
  with I1–I5 do not fit otherwise).

Whether a client is connected, when it last was and what it moved is added by the Admin API
(`app/ui/src/clients.rs`): a user by its connections in the tracker, a peer by its handshake and the device's counters.

## Tests

`src/tests.rs`: golden files of the formats (`tests/golden`, `OURS_BLESS=1` overwrites them),
the `awg` file is read back by `conf::parse`; adding to YAML (the next address, comments
intact, the key not stored, removal, an endpoint without `peers`); adding to `config_file` and
removal (the text appended, no temporary files, a read-only file is an error); a file changed by hand;
users of each protocol; disabling and new keys; `host`, `dns` and names; links —
a golden file and parsing the subscription with the `subscriptions` module (the server fields match); exporting an
existing peer without the key; the list. `src/wg.rs`: address allocation, `public_endpoint`. `src/edit.rs`: a key of an item. With running processes —
`app/ours/tests/users.rs`: signing in with the link given, disabled, with new keys, removed; a peer's counters over a rebuilt
endpoint and a `config_file` left as it was.
