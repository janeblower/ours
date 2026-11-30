English | [Русский](../../ru/usage/examples/server.md)

# Server on a VPS

A server with two inbounds on port 443: VLESS with REALITY over TCP and Hysteria 2 over UDP.
REALITY needs no certificate: to anyone without the key the server answers as a real site.
Hysteria 2 runs over QUIC and is faster on lossy networks, but it needs a certificate for your
own domain. The client tries REALITY and falls back to Hysteria 2 if REALITY does not answer.

You need: a VPS with Linux, a domain `vpn.example.com` pointing to it (for Hysteria 2 only), and a
certificate for that domain, for example from Let's Encrypt (`certbot certonly --standalone -d
vpn.example.com`).

## Keys

On any machine:

```sh
ours generate reality-keypair   # PrivateKey for the server, PublicKey for the client
ours generate uuid              # the user's uuid
ours generate rand 8 --hex      # short_id
ours generate rand 16 --base64  # Hysteria 2 password
```

For REALITY's `handshake.server` and `sni`, pick someone else's site with TLS 1.3 that is
reachable from the client's network and not blocked there; not your own domain. It is better if
it is close to the VPS.

## Server

`/etc/ours/config.yaml`:

```yaml
log:
  level: info

inbounds:
  vless-in:
    vless:
      listen: ":443"
      users:
        - name: alice
          uuid: 88a58c49-bc95-4797-835b-883e345536d5
          flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        reality:
          handshake:
            server: www.example.com:443
          private_key: gDYKEVP_HyaNvNgoRnAUMw7XBbTY9YPyFjJVuGcNm34
          short_id: [2c97154e0c1ce004]
  hy2-in:
    hysteria2:
      listen: ":443"
      users:
        - name: alice
          password: UL7HLbpgC79KYDw2Bkt1AA==
      masquerade: https://www.example.com/
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem

outbounds:
  direct:
    direct:

route:
  rules:
    - match:
        ip_is_private: true
      to: block
  final:
    outbound: direct
```

- Both inbounds are on `:443`: VLESS listens on TCP, Hysteria 2 on UDP, they do not get in each
  other's way.
- The rule with `ip_is_private` keeps clients from reaching the server's local network and
  `127.0.0.1` through it.
- `masquerade` is what Hysteria 2 answers to an ordinary browser that comes to
  `https://vpn.example.com` over HTTP/3: here, the content of someone else's site.
- Users can be added as a list; `name` goes into the log and the dashboard.

Let's Encrypt certificates are in `/etc/letsencrypt/live/vpn.example.com/fullchain.pem` and
`privkey.pem`: point to these paths or copy the files. The files are reread when they change, so
renewing the certificate needs no restart.

Check, then run as a service (the unit is in [Installation](../install.md#running-as-a-service)):

```sh
ours check -c /etc/ours/config.yaml
sudo systemctl enable --now ours
```

Open 443/tcp and 443/udp in the VPS firewall.

## Client

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080

outbounds:
  reality:
    vless:
      server: vpn.example.com:443
      uuid: 88a58c49-bc95-4797-835b-883e345536d5
      flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        utls:
          fingerprint: chrome
        reality:
          public_key: 7r2W5J3jxGzHWeG2i3PcD3w9hZNkQzrCiyyCgWn4LTc
          short_id: 2c97154e0c1ce004
  hy2:
    hysteria2:
      server: vpn.example.com:443
      password: UL7HLbpgC79KYDw2Bkt1AA==
      tls:
        sni: vpn.example.com
  direct:
    direct:

groups:
  proxy:
    members: [reality, hy2]
    rank: order

route:
  rules:
    - match:
        ip_is_private: true
      to:
        outbound: direct
  final:
    group: proxy
```

- `rank: order` is the first member that answers the probes: REALITY, and if it is unavailable,
  Hysteria 2 ([groups](../config/groups.md)).
- REALITY's `sni` is the same third-party site as on the server; Hysteria 2's is your domain.
- Either side can be sing-box or Xray instead of ours, with the same values.

Check from the client:

```sh
ours run -c client.yaml
curl -x socks5h://127.0.0.1:1080 https://www.example.com/
```

If connections do not go through, see [Troubleshooting](../troubleshooting.md).
