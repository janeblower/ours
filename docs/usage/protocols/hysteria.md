English | [Русский](../../ru/usage/protocols/hysteria.md)

# `hysteria`

Hysteria v1 (protocol version 3) over QUIC: the first stream of a connection carries the hellos
that authenticate the client and fix the speeds; after that there is a QUIC stream for each TCP
connection or UDP session, and UDP goes as QUIC datagrams. Congestion control is Brutal at the
negotiated speed. Compatible with sing-box `hysteria`. For new installations
[Hysteria 2](hysteria2.md) is better.

TLS (the [`tls`](../blocks/tls.md) block) is required; the default ALPN is `hysteria`. The shared
QUIC fields are in [quic.md](../blocks/quic.md).

A speed is given either as a string with units (`up: "100 Mbps"`; also `Kbps`, `Gbps`, and `MBps`
for bytes) or as a number of megabits (`up_mbps: 100`). The string takes precedence over the
number.

## Inbound

| Field | Type | Default | Meaning |
|---|---|---|---|
| `up`, `up_mbps` | string / number | required | The server's send speed |
| `down`, `down_mbps` | string / number | required | The server's receive speed |
| `users` | list of `{name, auth, auth_str}` | — | Users: `auth_str` is the password as a string, `auth` bytes in base64 |
| `obfs` | `{xplus: {password}}` | — | XPlus obfuscation; the kind is a key, `password` is required |

Socket settings are the [`listener`](../blocks/listen.md) block. The deprecated
`recv_window_conn`, `recv_window_client`, `max_conn_client`, `disable_mtu_discovery` apply if the
corresponding fields of the [`quic`](../blocks/quic.md) block are not set; these are hysteria v1
settings, which is why they are in the protocol and not in the shared block.

## Outbound

| Field | Type | Default | Meaning |
|---|---|---|---|
| `server` | `host:port` | required | The server address; the port can be omitted with `hop` |
| `hop` | block | — | Port hopping: `ports` — a list of `"port"` or `"start:end"`; `interval` — the port change interval, `30s` by default, no less than `5s` |
| `up`, `up_mbps` | string / number | required | The client's send speed |
| `down`, `down_mbps` | string / number | required | The client's receive speed |
| `auth_str`, `auth` | string / base64 | — | The user's password |
| `obfs` | `{xplus: {password}}` | — | XPlus obfuscation; the kind is a key, `password` is required |
| `network` | `tcp`, `udp` or a list | both | What to pass |

The deprecated `recv_window_conn`, `recv_window`, `disable_mtu_discovery` work as for the inbound.
Blocks: [`tls`](../blocks/tls.md) (required), [`dial`](../blocks/dial.md).

## Example

```yaml
inbounds:
  hy-in:
    hysteria:
      listen: ":8443"
      up: "200 Mbps"
      down_mbps: 200
      obfs:
        xplus:
          password: obfs-secret
      users:
        - name: alice
          auth_str: secret
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
outbounds:
  hy-out:
    hysteria:
      server: hy.example.com:8443
      up_mbps: 50
      down: "200 Mbps"
      auth_str: secret
      obfs:
        xplus:
          password: obfs-secret
      tls:
        sni: hy.example.com
route:
  final:
    outbound: hy-out
```
