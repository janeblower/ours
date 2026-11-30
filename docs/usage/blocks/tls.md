English | [Русский](../../ru/usage/blocks/tls.md)

# The `tls` block

Enables TLS on an inbound or outbound. The presence of the block already means "enabled";
`enabled` cannot be written. The server name is `sni` (not `server_name`: the loader rejects that
field).

Which protocols take the block is in the [table](README.md#which-protocol-takes-which-blocks).
TLS is mandatory for `trojan` (inbound and outbound), `anytls` (outbound), `hysteria`,
`hysteria2`, `tuic`. REALITY is described separately: [reality.md](reality.md).

## Outbound (client)

| Field | Type | Default | Meaning |
|---|---|---|---|
| `sni` | string | the `server` address | The server name in the ClientHello and for certificate verification |
| `disable_sni` | bool | `false` | Do not send SNI; the certificate is still verified against the name |
| `insecure` | bool | `false` | Do not verify the certificate chain |
| `alpn` | string or list | — | ALPN; with the field empty the transport supplies its own (`h2` for gRPC and so on) |
| `min_version`, `max_version` | `"1.2"`, `"1.3"` | `1.2` … `1.3` | The version range; `1.0` and `1.1` are an error: TLS below 1.2 is not supported |
| `cipher_suites` | list | the rustls set | Cipher suites by their Go names (`TLS_AES_128_GCM_SHA256`, …) |
| `curve_preferences` | list | `X25519MLKEM768`, `X25519`, `P256`, `P384` | Key exchange groups in order; `P521` is not supported |
| `certificate`, `certificate_path` | PEM / path | the system store | Your own root certificates instead of the store |
| `certificate_public_key_sha256` | list of base64 | — | Public key pinning; incompatible with `certificate*` |
| `certificate_sha256` | list of hex | — | SHA-256 of the server's certificate (the leaf or an issuer in the chain), Xray `pinnedPeerCertSha256` |
| `verify_names` | list | — | Names the certificate may be issued for, instead of `sni`, Xray `verifyPeerCertByName` |
| `client` | block | — | The client certificate (mTLS) the outbound presents to the server: `certificate` or `certificate_path` and `key` or `key_path` |
| `utls` | block | — | A browser ClientHello fingerprint, see below |
| `fragment` | block | — | ClientHello fragmentation, see below |
| `ktls` | block | — | `tx`, `rx`: hand send/receive encryption to the kernel (kTLS, unstable), see below |
| `handshake_timeout` | duration | `15s` | The handshake time limit |
| `engine` | string | omitted | On outbound TLS, an empty string and the compatibility value `go` select the same implementation as omitting the field |
| `reality` | block | — | [REALITY](reality.md) |

`verify_names` and `certificate_sha256` are extensions from Xray; sing-box does not have them.

By default, like Go in sing-box, the client offers the post-quantum hybrid group `X25519MLKEM768`
and an X25519 key along with it, so a server without the hybrid picks X25519 without an extra
handshake round trip; the server prefers `X25519MLKEM768`. An explicit `curve_preferences` sets
both the set and the order. `curve_preferences` does not affect uTLS: the fingerprint sets the
groups.

### `utls`

```yaml
tls:
  sni: example.com
  utls:
    fingerprint: chrome
```

`fingerprint`: `chrome` (the default; `chrome_psk`, `chrome_pq` and the other chrome variants give
the same fingerprint), `firefox`, `edge`, `safari`, `ios`, `qq`, `random` (one of the modern
browsers, chosen once per process), `randomized` (Chrome 133 or Chrome 131, chosen once per
process). `chrome`, `firefox` and `randomized` offer `X25519MLKEM768`, which the REALITY server in
Xray requires. `firefox` is Firefox 148, as in Xray (in sing-box it is Firefox 120 without the
post-quantum group), with zlib, brotli and zstd certificate compression. `360` and `android` offer
only TLS 1.2 and are rejected. With `utls` the client speaks only TLS 1.3: a `max_version` below
`1.3` is an error.

#### Known limitations of the fingerprint

`fingerprint` repeats the browser's ClientHello byte for byte, but does not make the connection
indistinguishable from a browser: after the ClientHello the behavior is its own, as with uTLS in
sing-box, not the browser's.

- TLS 1.3 only. The presets announce TLS 1.2 and its ciphers, but if the server picks 1.2 the
  client answers with a `protocol_version` alert, where a browser and uTLS in Go would continue
  the handshake.
- There is no session resumption: `session_ticket` and `psk_key_exchange_modes` are announced,
  tickets from the server are dropped, every connection is a full handshake (as in sing-box; a
  browser would resume). `chrome_psk` and the other variants with `psk` are aliases of `chrome`
  without PSK.
- The answer to ALPS goes as a separate record before Finished, as in uTLS; whether BoringSSL
  merges these messages into one record has not been checked.
- After a HelloRetryRequest the `cookie` extension is put in a random place, including for presets
  without extension shuffling.
- With the `ws` and `httpupgrade` transports ALPN is only `http/1.1`, while ALPS still names `h2`
  (the same in uTLS).
- The browser versions are those of sing-box 1.14.4 (metacubex/utls): Chrome 133, Edge 85, Safari
  16.0, iOS 14, QQ 11.1; these are already rare fingerprints in traffic. `firefox` is Firefox 148.
- The `ws` and `httpupgrade` transports under `utls` send the `User-Agent` of the same browser of
  the same version (for `random` and `randomized`, of the chosen one): Chrome and Edge give
  `X11; Linux x86_64` (since the User-Agent reduction Chrome names x86-64 on any Linux, and Edge 85
  for Linux was x86-64 only), Firefox the build's architecture (`x86_64` or `aarch64`), Safari
  macOS, iOS an iPhone, QQ Windows. The QQ Browser 11.1 string is plausible but has not been
  compared with a capture. The other request headers are those of the sing-box Go client: there
  are no browser `Origin`, `Accept-Language`, `Cache-Control` or
  `Sec-WebSocket-Extensions: permessage-deflate`, and the header order is not a browser's. A
  `User-Agent` in `headers` takes precedence; without `utls` it is `Go-http-client/1.1`.
- `randomized` picks one of the real Chrome versions, 133 or 131 (131 has the old ALPS extension
  code), once per process. The set of ciphers and extensions is the browser's and does not change
  between connections; the extension order and random values change on every connection, as with
  Chrome. In sing-box `randomized` is the uTLS generator with a random set chosen once per process
  (in 1.14.4 it does not establish a connection: Go TLS rejects the groups it offers); such a set
  matches no browser, so here the variants are limited to real Chrome versions.

### ClientHello fragmentation

```yaml
tls:
  sni: example.com
  fragment:
    packet: true
    record: true
    fallback_delay: 500ms
```

`packet` splits the first ClientHello at a random point inside the SNI into two socket writes with
a `fallback_delay` pause between them (`500ms` by default; TCP_NODELAY for the duration of the
handshake). `record` moves the same ClientHello into two valid TLS records. Together they give two
TLS records sent separately. The rest of the traffic does not change. Over QUIC (`hysteria*`,
`tuic`) fragmentation is an error.

### kTLS (unstable)

kTLS is unstable and not part of the regular build: it is built only with
`cargo build -p ours --release --features unstable-ktls`. Without it `ktls` in the config is a
load error; with it, a warning at startup. kTLS gives no measurable gain.

`ktls: {tx: true, rx: true}` hands encryption to the Linux kernel after the handshake (the `tls`
module is needed). kTLS requires TLS 1.3; with a TLS 1.2 handshake the connection ends with an
error. As in sing-box, enabling it writes a warning to the log: there is a gain only with `splice`
forwarding (direct TCP, VLESS without a transport). Over QUIC it is an error.

## Inbound (server)

| Field | Type | Default | Meaning |
|---|---|---|---|
| `certificate`, `certificate_path` | PEM / path | required (without REALITY) | The certificate chain; the file is reread when it changes |
| `key`, `key_path` | PEM / path | required (without REALITY) | The private key |
| `insecure` | bool | `false` | Without `certificate` and `key`, serve a self-signed certificate (for tests) |
| `sni` | string | — | The server name; for REALITY, the name that is accepted |
| `alpn` | list | from the transport | The server's ALPN |
| `min_version`, `max_version`, `cipher_suites`, `curve_preferences` | | | As for the client |
| `client_auth` | block | — | Verification of client certificates, see below |
| `ktls` | block | — | kTLS, as for the client |
| `handshake_timeout` | duration | `15s` | The handshake time limit |
| `reality` | block | — | [REALITY](reality.md) |

### Built-in answer to a foreign client

A public `trojan`, `vless` or `anytls` server is best hidden behind REALITY or `fallbacks` to a
real web server: then an active probe sees a live site. The built-in answer is a fallback for when
there is neither. A connection that got through TLS but turned out not to be a client of the
inbound gets the same as from Caddy 2 without a site for the requested name (compared with Caddy
2.11.9):

- an HTTP/1 request gets an empty `200 OK` with `Server: Caddy`, `Date` and `Content-Length: 0`;
  the connection stays open for the next request, and `Connection: close` and HTTP/1.0 close it,
  as Go `net/http` does;
- bytes that do not parse as HTTP get Go `net/http`'s `400 Bad Request` as soon as the first line
  ends (or the connection, or the time for the first request);
- with ALPN `h2`, a `200` answer with `server: Caddy` over HTTP/2;
- then `close_notify` and an ordinary TCP close (FIN), the same on TLS 1.3 and 1.2.

The inbound may wait for a request no longer than `listener.first_request` (60 s by default, as
Caddy). A transport stream (`ws`, `grpc`, `http` and so on) in which the protocol itself refused is
closed in the transport's normal way: WebSocket close, END_STREAM. An inbound with TLS on a
non-loopback address without `fallbacks` and REALITY writes a warning at startup. How this answer
differs from a real Caddy is in the
[differences](../../architecture/differences/protocols.md#answering-a-foreign-client-on-inbounds-with-tls).

### `client_auth`

| Field | Type | Default | Meaning |
|---|---|---|---|
| `mode` | string | `no` | `no`, `request`, `require-any`, `verify-if-given`, `require-and-verify` |
| `certificate`, `certificate_path` | PEM / list of paths | — | Roots for verifying client certificates |
| `public_key_sha256` | list of base64 | — | Pinning of client keys |

The sing-box names (`kernel_tx`, `record_fragment`, `client_key_path`, `client_authentication`, …)
are an error with a hint: ``tls: `kernel_tx` is `ktls.tx` ``.

## Not supported

- `ech` (Encrypted Client Hello) — the schema accepts the field, but neither the client nor the
  server starts with it: `tls.ech: not implemented yet`.
- `spoof: {sni, method}` — `tls.spoof: not implemented yet`.

## Example: client

```yaml
outbounds:
  proxy:
    trojan:
      server: proxy.example.com:443
      password: secret
      tls:
        sni: proxy.example.com
        alpn: [h2, http/1.1]
        utls:
          fingerprint: firefox
        fragment:
          packet: true
route:
  final:
    outbound: proxy
```

## Example: server that verifies clients

```yaml
inbounds:
  trojan-in:
    trojan:
      listen: ":443"
      users:
        - name: alice
          password: secret
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
        min_version: "1.3"
        client_auth:
          mode: require-and-verify
          certificate_path: [/etc/ours/ca.pem]
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
```

The description of the module for developers is `../../architecture/modules/tls.md`.
