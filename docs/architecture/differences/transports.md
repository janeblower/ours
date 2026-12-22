English | [Русский](../../ru/architecture/differences/transports.md)

# Transports and multiplexing

Ours: `modules/transports/{ws,grpc,http,httpupgrade,xhttp}`, the shared code — `modules/transports/transport`.
The kind is chosen by the key of the `transport` block; an unknown one — ``unknown transport `x`; available: …``.

## sing-box's V2Ray transports

| What | Status | Where | Verdict |
|---|---|---|---|
| `quic` (the V2Ray QUIC transport) | **no** | no `transport.quic` kind is registered; the `quic` extension of `modules/transports/transport` is the dialer of XHTTP over HTTP/3, not the V2Ray QUIC transport; in subscriptions — `unsupported QUIC transport` (`modules/config/subscriptions/src/links.rs`) | rarely needed: removed in Xray, rare in subscriptions |
| `grpc` | present: on top of our own h2, with `grpc-status` in trailers and grpc-go's answers to foreign requests; on accepting, grpc-go's SETTINGS (`MAX_FRAME_SIZE` 16384) before anything is read, a non-HTTP/2 greeting is closed on; no other SETTINGS at the start: as in grpc-go, windows start at 64 KiB and grow by BDP estimation (a PING, then a connection `WINDOW_UPDATE` and SETTINGS `INITIAL_WINDOW_SIZE`, up to 16 MiB); like grpc-go, no stream limit is announced: past 250 open streams a new one is refused with `REFUSED_STREAM`; under TLS (not REALITY) in `trojan` and `vless` a connection that agreed on no ALPN is closed before any byte, as grpc-go closes it; our own message length limit (16 MiB); the client sends `User-Agent: grpc-go/1.48.0` | `modules/transports/grpc`, `crates/proto/src/h2/grpc.rs` | — |
| `grpc` client: compression of its own messages, `multiMode` | **no**: we accept gzip-compressed and `TunMulti`, we send uncompressed in `Tun` ourselves | `crates/proto/src/h2/grpc.rs` | rarely needed |
| `http` | present (h2 with TLS, h1 without) | `modules/transports/http` | — |
| `ws` (with early data), `httpupgrade` | present | `modules/transports/ws`, `httpupgrade` | — |
| Half-close in `ws` | **beyond the reference**: the reference answers a close frame at once and ends both ways. Ours sends its close frame at a shutdown, and answers the peer's only at its own shutdown, writing until then: between two ours ends each way goes on after the other ended; with the reference the other way ends as before | `modules/transports/ws/src/conn.rs` | — |
| `X-Forwarded-For` on the `ws`, `http`, `grpc`, `httpupgrade` and `xhttp` servers | **different**: taken as the source only from a peer in `trusted_proxies` (loopback when it is empty), and the rightmost address that is not trusted rather than the leftmost; sing-box takes the leftmost from any client, which then chooses the address `source_ip_cidr` rules and the log see. Xray's `sockopt.trustedXForwardedFor` lists header names whose presence makes it take the leftmost address, whoever sent them | `crates/transport-api/src/lib.rs` (`forwarded_source`) | — |
| The `User-Agent` of `ws` and `httpupgrade` clients | **different**: under `utls` — that of the browser with the same fingerprint and version (for `random`/`randomized` — the chosen one), without `utls` — `Go-http-client/1.1`, as in sing-box; sing-box sends the Go one even with a Chrome fingerprint. The other browser headers (`Origin`, `Accept-Language`, `Sec-WebSocket-Extensions`) are absent, the order is Go's | `libs/tls13/src/presets.rs` (`user_agent`), `Setup::browser` | — |
| `path` of `ws` and `httpupgrade`, `host` of `httpupgrade` | **different**: `path` is the path itself on both sides: the client escapes every byte that needs it, `%` included, as Xray's `httpupgrade` client does; the server unescapes the request path and compares, as both references' servers do. sing-box's client takes `path` as already escaped: `/a%20b` goes out as is from it and as `/a%2520b` from ours. With early data in the path, the server compares the escaped path (sing-box compares it as written and refuses a path that needs escaping). A `host` outside visible ASCII is a configuration error: Go's client sends an IDN in punycode and Go's server refuses anything else | `crates/proto/src/http1.rs` (`escape_path`, `path`), `modules/transports/{ws,httpupgrade}` | — |

The fields of `ws`, `grpc`, `http`, `httpupgrade` match the reference's `option/v2ray_transport.go` by name.

| What | Status | Where | Verdict |
|---|---|---|---|
| The server's answers to foreign requests (another path, host, method, not HTTP) | **present**: as with the reference's Go `net/http`: the standard phrase, `Date`, `Content-Length: 0`, the connection stays open for the next request (not after `CONNECT`, as in Go since 1.26.10); `HEAD`, `OPTIONS *`, absolute and authority targets, `HTTP/1.x`, `PRI *`, higher versions (`505`), `CONNECT`, `Expect` (`417` for an unknown one), an unknown `Transfer-Encoding` (`501`), folded fields, spaces in names, bytes outside UTF-8 and lines ending in a lone `\n` are answered as Go answers them (`requests_are_answered_as_go_answers_them`); on a `ws` path — the gobwas/ws texts | `crates/proto/src/http1.rs` (`serve`, `refuse`) | — |
| The same: the body of a refused request | **different**: `chunked` and a body of 256 KiB and more close the connection (`Connection: close`); Go skips a shorter `chunked` one too | the same place | rarely needed |
| The same: an absolute target whose host no URL may have (`http://a^b/`, `http://[::1/`) | **different**: answered as any other target; Go answers `400`, as we do only for a port that is no number | the same place (`request_line`) | rarely needed |
| HTTP/1: a request with `Transfer-Encoding` beside `Content-Length`, or over HTTP/1.0 | **different**: XHTTP answers `400` to a request with both and closes the connection; Go goes by `chunked` and keeps it. Any other refusal of either (`404` on another path, a preflight) keeps Go's status but closes the connection, as RFC 9112 (section 6.1) requires. XHTTP closes it after any HTTP/1.0 packet | `modules/transports/xhttp/src/server.rs` (`h1_loop`), `crates/proto/src/http1.rs` (`empty_answer`) | — (behind a front end that believes the length, the rest of the body and another client's request would be taken for each other) |
| The same: a head longer than 64 KiB | **different**: the connection is closed silently; Go answers `431` | the same place | rarely needed |
| The same in HTTP/2 | present: the fields are as in Go (`content-length`, `date`), HPACK-encoded as Go encodes them (indexing, Huffman) | `modules/transports/http`, `xhttp`, `libs/h2/src/hpack` | — |
| HTTP/2 client (`http`, `grpc`, `xhttp`): the start of a connection | present: as Go's `x/net/http2` client, as sing-box and Xray have it — SETTINGS `{ENABLE_PUSH 0, INITIAL_WINDOW_SIZE 4 MiB, MAX_FRAME_SIZE 16384, MAX_HEADER_LIST_SIZE 10 MiB}` and a connection `WINDOW_UPDATE` of 1 GiB, byte for byte | `libs/h2/src/conn.rs` (`Config::go_client`) | — |

## Xray transports

| What | Status | Where | Verdict |
|---|---|---|---|
| XHTTP (`splithttp`) | **beyond the reference** (sing-box) | `modules/transports/xhttp` | — |
| XHTTP packet-up: the default `scMinPostsIntervalMs` pause | **different**: skipped when a full request is already queued; one set explicitly is always honoured | `modules/transports/xhttp/src/client.rs` (`Posts::run`) | — (in Xray the upload is capped at 1 MB per 30 ms, ~270 Mbit/s per connection) |
| XHTTP `scStreamUpServerSecs`, `serverMaxHeaderBytes`, `trustedXForwardedFor`, `congestionController`, `cwnd`, `h2Params` | **silent** in subscriptions (server or QUIC parameters) | `modules/config/subscriptions/src/xhttp.rs` (`IGNORED`) | — |
| XHTTP ranges (`xPaddingBytes`, `uplinkChunkSize`, `sessionIDLength` and others as `from-to`) | **different**: one value; from a subscription the lower bound is taken (for `sessionIDLength` — the upper one) | the same place | — |
| XHTTP server: padding in the `stream-up` response every `scStreamUpServerSecs` | **no**: the response has no body until the upload ends | `modules/transports/xhttp/src/server.rs` | rarely needed: Xray clients do not expect it |
| XHTTP server: sessions and packets of clients it has not authenticated yet | **beyond the reference**: one address (an IPv6 /64; behind `trusted_proxies`, the client's) holds at most 1/8 of the sessions waiting for their download and of the uploaded packets the inbound keeps, and all such clients together at most half the packets, the rest being left to the clients the inbound authenticated; Xray limits neither. The price: four addresses whose sessions wait unclaimed (up to 30 s each) fill that half, and until they expire a new packet-up session of anyone gets `408`, its first packet having no place; clients behind one CGNAT address share one 1/8 | `modules/transports/xhttp/src/server.rs` (`SHARES`, `UNKNOWN`) | — (a client that knows the path but not the key must not take the memory of those who know both) |
| XHTTP HTTP/3 and `download` for `trojan` | **no**: only for `vless` | `modules/protocols/vless/src/connector.rs` | rarely needed: on request |
| RAW/TCP with `header.type: http` | **partial**: read without TLS, over TLS — `unsupported TCP header over TLS: http` | `modules/config/subscriptions/src/links.rs`, `xray.rs` | rarely needed |
| mKCP | **no** | — | rarely needed: rare in subscriptions |
| `domainsocket`, `quic` | **no** | — | junk: removed in Xray |
| XDRIVE (a tunnel through Google Drive or a templated HTTP backend) | **no** | — | rarely needed: appeared in v26.9.30 |
| `masque` (CONNECT-IP as a transport) | **no** | — | rarely needed, together with the MASQUE endpoints (see [protocols.md](protocols.md)) |
| `finalmask` (`sudoku`, `header-*`, `mkcp-*`, `salamander` outside Hysteria 2, `xdns`, `xicmp`, `xmc`, `udpHop`, `realm`) | **no**; `fragment`, `noise` — **silent** | `modules/config/subscriptions/src/common.rs` (`masks`) | `fragment` — do through TLS fragmentation; the rest — rarely needed |

## Multiplexing (`mux`)

| What | Status | Where | Verdict |
|---|---|---|---|
| `smux`, `yamux`, `h2mux` | present | `modules/protocols/mux` | — |
| Half-close in `smux` and `anytls` | **beyond the reference**: the protocols have none, the reference takes a FIN for the end of both ways. Ours sends FIN at a shutdown and reads on, and writes after the peer's FIN: between two ours ends each way goes on after the other ended; with the reference the other way ends as before. In `anytls` the ends tell each other in the settings (`half-close=1`, a key the reference ignores), and with a peer that does not say it, a FIN ends both ways, as the reference has it; a version 1 server, which sends no settings at all, counts as such 3 s after the client's settings | `modules/protocols/mux/src/smux.rs`, `modules/protocols/anytls/src/session.rs` | — |
| `mux` for vmess | **no** | see [protocols.md](protocols.md) | missing: together with vmess |
