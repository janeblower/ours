English | [Русский](../../ru/usage/transports/grpc.md)

# The `grpc` transport

gRPC "lite": each protocol stream is an HTTP/2 request `POST /<service_name>/Tun` with
`content-type: application/grpc`, and the data are protobuf messages with bytes. Compatible with
sing-box `grpc` and Xray/V2Ray gRPC (gun). Passes through CDNs that support gRPC.

From the network's side it is a gRPC call as grpc-go makes it:

- the server ends a stream with the trailer `grpc-status: 0`; to a request that is not a call of
  this service it answers as grpc-go does: `415` without `content-type: application/grpc`, `405`
  for anything but `POST`, `grpc-status: 12` (`unknown service …`) for a foreign path;
- the client treats a `grpc-status` other than `0` — in trailers or in an answer without a body —
  as an error with the text from `grpc-message`;
- the server also accepts `/<service_name>/TunMulti`, the Xray `multiMode`, where a message
  carries several chunks; the client sends `Tun`;
- gzip-compressed messages (`grpc-encoding: gzip`) are accepted; ours itself does not compress.

The outbound's streams go in HTTP/2 sessions with the server, laid out as `session_mode` says.
HTTP/2 is required: with TLS by ALPN `h2`, without TLS as unencrypted HTTP/2 (prior knowledge);
the server rejects an HTTP/1.1 request.

## Fields

| Field | Type | Default | Meaning |
|---|---|---|---|
| `service_name` | string | `""` | The service name; the request path is `/<service_name>/Tun` |
| `idle_timeout` | duration | `0` (off) | After how much idleness without streams to check the session with a ping |
| `ping_timeout` | duration | `15s` | How long to wait for the ping answer before closing the session |
| `permit_without_stream` | bool | `false` | Send pings even when there are no streams |
| `session_mode` | string | `per_shard` | How the client lays out streams across HTTP/2 sessions (an ours extension, see below) |
| `session_per_shard` | bool | `false` | Deprecated: the same as `session_mode: per_shard` |
| `share_session` | bool | `false` | Deprecated: the same as `session_mode: shared` |

A session — its TLS and HTTP/2 frames — is run by one task on one core. If that core is saturated
and another is free, the session moves to it, while the stream relays stay on theirs
(`runtime.stream_placement`, [runtime](../config/runtime.md#http2-session-streams)), on both the
client and the server. The values of `session_mode`:

- `per_shard` — a session of its own for each execution thread (shard) of the client, opened with
  the shard's first stream; all of the shard's streams go in it. The session itself may run on
  another shard. A session that closed or got a GOAWAY is replaced by the shard with a new one.
  There are as many connections as shards in use.
- `shared` — one session per outbound for all streams, as in sing-box and Xray: the fewest
  handshakes and connections through a CDN, but everything is bound by one core.
- `per_stream` — a stream does not share a busy session: if there is no free one, another one is
  opened, and it is closed with a GOAWAY together with its last stream; the first one stays even
  without streams. The result is a connection per simultaneous stream.

The deprecated flags are accepted with a warning in the log; `session_per_shard` together with
`share_session`, or a flag that contradicts `session_mode`, is a configuration error.

## Example

```yaml
inbounds:
  trojan-grpc:
    trojan:
      listen: ":443"
      users:
        - password: secret
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
      transport:
        grpc:
          service_name: TunService
outbounds:
  grpc-out:
    trojan:
      server: grpc.example.com:443
      password: secret
      tls:
        sni: grpc.example.com
      transport:
        grpc:
          service_name: TunService
          idle_timeout: 60s
          ping_timeout: 20s
route:
  final:
    outbound: grpc-out
```
