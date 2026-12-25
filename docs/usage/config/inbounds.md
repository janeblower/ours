English | [Русский](../../ru/usage/config/inbounds.md)

# `inbounds` — inbounds

An inbound accepts connections: it listens on an address and parses the client's protocol. What
to do with a connection next is decided by the [routing rules](route/README.md): sniffing and DNS
hijacking are rule actions, not properties of the inbound.

```yaml fragment
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080
  socks-lan:
    socks:
      listen: 192.168.1.1:1080
      users:
        - username: alice
          password: secret
```

The key is the inbound's name. Under it there is exactly one protocol block and, if the protocol
takes them, shared blocks.

## Protocols

| Block | What it accepts |
|---|---|
| `mixed` | An HTTP proxy and SOCKS on one port |
| `http` | An HTTP proxy |
| `socks` | SOCKS4/4a/5 |
| `direct` | Connections as they are, with a given destination address |
| `tproxy` | Linux transparent interception (TPROXY), with `auto_nft` |
| `redirect` | Linux transparent TCP interception through `redirect` |
| `tun` | A TUN device with `auto_route` and `auto_redirect` |
| `shadowsocks`, `vless`, `trojan`, `anytls`, `shadowtls` | The server side of proxy protocols |
| `hysteria`, `hysteria2`, `tuic` | Proxy protocols over QUIC |
| `mtproto` | The Telegram proxy (MTProxy) |

The fields of each protocol are in [Protocols](../protocols/README.md). The listening address is
one string, `listen: host:port`; the shared listener fields are in [listen](../blocks/listen.md).

A protocol that is not in this build is an error listing the available ones; a protocol that does
not exist at all (`vmess`, `naive`, …) is ``unknown inbound type `vmess` ``.

## Shared blocks

| Block | Protocols |
|---|---|
| `tls` | `http`, `mixed`, `trojan`, `vless`, `anytls`, `hysteria`, `hysteria2`, `tuic` |
| `transport` | `trojan`, `vless` |
| `mux` | `vless`, `trojan`, `shadowsocks` |
| `listener` | all |
| `reload` | all |

An inbound has no `dial` block: its socket parameters are in the [`listener`](../blocks/listen.md)
block, next to the protocol block. An extra block is the error ``inbound `x`: `socks` takes no `tls` block``.

Example: VLESS with TLS and WebSocket.

```yaml fragment
inbounds:
  vless-in:
    vless:
      listen: 0.0.0.0:443
      users:
        - name: alice
          uuid: bf000d23-0752-40b4-affe-68f7707a9661
      tls:
        certificate_path: cert.pem
        key_path: key.pem
      transport:
        ws:
          path: /ws
```

Blocks: [tls](../blocks/tls.md), [transports](../transports/README.md), [mux](../blocks/mux.md),
[listener](../blocks/listen.md), [reload](../blocks/reload.md).

## Inbound names

An inbound's name is used in the `inbound` condition of `route` and `dns` rules, in
`explain --inbound`, and in the dashboard. Inbound names are a separate namespace: an inbound may
have the same name as an outbound. A name that does not exist in an `inbound` condition is a build
error: ``route names inbound `typo`, which is not in the configuration``.

The inbounds that `dns.listen` creates get the first free names out of `dns`, `dns-1`, … (see
[DNS](dns/README.md)).

## Reload

On reload an inbound whose settings did not change keeps working without interruption. A changed
inbound is rebuilt: the new one takes over the old one's socket if the address is the same. What
happens to already accepted connections is set by [`reload`](reload.md).

A change of `users` alone does not rebuild the inbound: for `http`, `mixed`, `socks`,
`shadowsocks`, `trojan`, `anytls`, `hysteria`, `hysteria2`, `tuic`, `vless` and `mtproto` the new list applies
at once. An invalid list (for example, a key that does not fit the `method` of `shadowsocks`)
rejects the whole reload.

A user who was removed, or whose entry changed in anything (the key, the name, `flow`), loses
access with the reload: the user's connections and sessions are closed under any
[`reload`](reload.md) policy, `keep` included. A session here is what carries many connections: the
QUIC connection of `hysteria`, `hysteria2` and `tuic`, the session of `anytls`, a
[`mux`](../blocks/mux.md) connection. A client with the old key does not get in again. The
connections of the other users keep working. The same holds for the users of `shadowtls`, though a
change of them rebuilds the inbound, and for all users of an inbound that was removed.

- Users without a `name` cannot be told apart: when one of them is removed or changed, all
  connections of the inbound without a user name are closed. Clients with a valid key reconnect.
- Two entries with one name on one inbound count as one user.
- An inbound with one `password` and no `users` (`shadowsocks`, `shadowtls` v2) has no users to
  revoke: after a change of the password the open connections stay, unless the policy is `close`.
