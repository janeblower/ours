English | [Русский](../../ru/usage/examples/router-full.md)

# Router with its own exits

The configuration of a working OpenWrt router with its keys, addresses, domains and outer ports
replaced. Unlike [Router](router.md), it has no subscription: everything goes directly except the
sites of the lists, which leave through one of two WireGuard tunnels, your own VPS or Cloudflare WARP.

What it has:

- [`tproxy`](../protocols/tproxy.md) with `auto_nft` for the LAN and the router itself, and DNS
  with [fakeip](../config/dns/fakeip.md);
- two [`wireguard`](../protocols/wireguard.md) endpoints with [AmneziaWG obfuscation](../protocols/wireguard.md#awg);
- [`adblock`](../config/adblock.md) for the whole network;
- two proxy ports for the LAN that always lead to a certain tunnel;
- a way into the home network's exits from outside: [VLESS](../protocols/vless.md) with REALITY over
  [XHTTP](../transports/xhttp.md), and [MTProxy](../protocols/mtproto.md) for Telegram;
- the [dashboard](../dashboard.md) with a login.

The kernel modules and the binary are the same as in [Router](router.md); a TUN device for
WireGuard also needs `kmod-tun` on OpenWrt.

## Configuration

`/etc/ours/config.yaml`:

```yaml
version: 1

log:
  level: warn

admin:
  listen: 127.0.0.1:9090
  users:
    - username: admin
      password_hash: "$argon2id$v=19$m=19456,t=2,p=1$M7Uf2X96OzDD8sKPt31Egg$N+3Ym7I/vdkUtfVcS7+7LlAB+ndUFikk5i0Hs86dzKw"

inbounds:
  lan:
    tproxy:
      listen: ":7895"
      auto_nft:
        interfaces: [br-lan]
        router: true
        dns: true
  warp-mixed:
    mixed:
      listen: ":6001"
    listener:
      interface: br-lan
  vps-mixed:
    mixed:
      listen: ":6002"
    listener:
      interface: br-lan
  vless-in:
    vless:
      listen: ":8443"
      users:
        - name: alice
          uuid: 7bded9f8-1c11-4298-9e15-8e693ef93014
        - name: bob
          uuid: 0c8bdd2b-06e5-435e-9498-a0f90817ad06
      tls:
        sni: www.example.com
        alpn: [h2]
        reality:
          handshake:
            server: www.example.com:443
          private_key: CF1d25YMhzARhNv7GInd7XC3hwnwgS2BQXy6BYszcX8
          short_id: 01e1914b3e834c70
      transport:
        xhttp:
          path: /xhttp
  mtproxy-in:
    mtproto:
      listen: ":9443"
      users:
        - name: alice
          secret: 775d6fd6961e733e6bdac1323afb9b0b
      fallbacks:
        - server: www.example.com:443

endpoints:
  vps:
    wireguard:
      mode: userspace
      address: [10.8.0.2/24]
      private_key: GDsfO7VPTn8E2M3bsVtrzu3qNYo3qWvGxhG5aAHlfWQ=
      mtu: 1412
      awg:
        jc: 4
        jmin: 40
        jmax: 70
        s1: 15
        s2: 18
        h1: 1000000001
        h2: 1000000002
        h3: 1000000003
        h4: 1000000004
      peers:
        - address: vpn.example.com
          port: 51820
          public_key: gCu2rnIMt/RBPYo/GyuuODqOR1WbaLBOQEJVJ0cn9Aw=
          pre_shared_key: gd/F19GxXiCzSZXdBbsek2qXhaX8Jam4FBDBzNAzrt8=
          allowed_ips: [0.0.0.0/0]
          persistent_keepalive_interval: 25
  warp:
    wireguard:
      mode: userspace
      address: [172.16.0.2/32, "2001:db8::2/128"]
      private_key: gJmNSwgYKJUmaccu3zdX9kPOEC7vvfbri1VHDJoHPVI=
      mtu: 1412
      awg:
        jc: 6
        jmin: 10
        jmax: 50
        h1: 1
        h2: 2
        h3: 3
        h4: 4
        i1: <b 0xc0ffee><r 16><t>
      peers:
        - address: engage.cloudflareclient.com
          port: 2408
          public_key: 5/0V4oyeussxdVlvVHkS8MaQQRTRG1niArMtBKVFHxQ=
          allowed_ips: [0.0.0.0/0, "::/0"]
          persistent_keepalive_interval: 25

outbounds:
  direct:
    direct:

http_clients:
  via-warp:
    detour: warp

rule_sets:
  ai:
    remote: https://github.com/ushan0v/forkop-lists/releases/latest/download/ai.srs
  telegram:
    remote: https://github.com/ushan0v/forkop-lists/releases/latest/download/telegram.srs
  tiktok:
    remote: https://github.com/ushan0v/forkop-lists/releases/latest/download/tiktok.srs
  github:
    remote: https://github.com/ushan0v/forkop-lists/releases/latest/download/github.srs
  discord:
    remote: https://github.com/ushan0v/forkop-lists/releases/latest/download/discord.srs
  ru-blocked-rkn:
    remote: https://github.com/ushan0v/forkop-lists/releases/latest/download/ru-blocked-rkn.srs
  ru-blocked-geo:
    remote: https://github.com/ushan0v/forkop-lists/releases/latest/download/ru-blocked-geo.srs
  hodca:
    remote: https://github.com/itdoginfo/allow-domains/releases/latest/download/hodca.srs
  warp-extra:
    inline:
      - domain_suffix: [example.net]
  vps-extra:
    inline:
      - domain_suffix: [example.com, example.org]

dns:
  listen: ":1053"
  upstreams:
    bootstrap:
      udp: 1.1.1.1
    google:
      https: dns.google
    office:
      udp: 192.0.2.53
    dnsmasq:
      udp: 127.0.0.1
  bootstrap: bootstrap
  fakeip:
    inet4: 198.18.0.0/16
    inet6: fc00::/112
  strategy: prefer_ipv4
  rules:
    - match:
        query_type: [A, AAAA]
      do:
        options:
          rewrite_ttl: 60
    - match:
        domain_suffix: use-application-dns.net
      to: block
    - match:
        domain_suffix: pool.ntp.org
      to:
        upstream: bootstrap
    - match:
        domain_suffix: office.example.com
      to:
        upstream: office
    - match:
        domain_regex: "^[^.]+$"
        domain_suffix: [lan, 10.in-addr.arpa, 168.192.in-addr.arpa]
      to:
        upstream: dnsmasq
    - match:
        query_type: [A, AAAA]
      do: fakeip
  final:
    upstream: google

adblock:
  block_response: nxdomain
  lists:
    adguard-dns:
      url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt
      enabled: true
    adaway:
      url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_2.txt
      enabled: true
    steven-black:
      url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_33.txt
      enabled: true
    adguard-popup:
      url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_59.txt
      enabled: true
    dan-pollock:
      url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_4.txt
      enabled: true
    hagezi-ultimate:
      url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_49.txt
      enabled: true
  rules:
    - "@@||shop.example.com^$important"
    - "|ads.example.net^"
    - "||localhost^$dnsrewrite=127.0.0.1"
    - "||nas.example.org^$dnsrewrite=192.168.1.10"
  stats:
    path: /tmp/ours/adblock
  log:
    file: true

route:
  default_http_client: via-warp
  rules:
    - do: sniff
    - match:
        protocol: bittorrent
      to:
        outbound: direct
    - match:
        inbound: vps-mixed
      to:
        outbound: vps
    - match:
        inbound: warp-mixed
      to:
        outbound: warp
    - match:
        rule_set: tiktok
      to:
        outbound: warp
    - match:
        rule_set: [ai, telegram, ru-blocked-geo, vps-extra]
      to:
        outbound: vps
    - match:
        rule_set: [github, discord, ru-blocked-rkn, hodca, warp-extra]
      to:
        outbound: warp
  final:
    outbound: direct

cache:
  path: /tmp/ours/cache
  store: [fakeip]
```

## What to replace

| What | Where from |
|---|---|
| `admin.users[].password_hash` | `ours generate password-hash` |
| `uuid` of the VLESS users | `ours generate uuid` |
| `reality.private_key`, `short_id` | `ours generate reality-keypair`, `ours generate rand 8 --hex` |
| `secret` of MTProxy | `ours generate rand 16 --hex` |
| `sni`, `handshake.server`, `fallbacks` | someone else's site that is reachable from where the clients are |
| `endpoints.vps` | the configuration of the client on your WireGuard or AmneziaWG server; `s1`, `s2` and `h1`–`h4` must be the same as on the server, and for plain WireGuard remove `awg` |
| `endpoints.warp` | the keys and addresses of your WARP registration |
| `br-lan` | the LAN interface |
| `office`, `office.example.com` | a network with its own DNS server; remove the upstream and its rule if there is none |

## How it works

DNS:

- The devices' queries are intercepted to `:1053`, so dnsmasq keeps port 53. Names without dots,
  `lan` and the reverse zones of the local network are asked of it.
- `use-application-dns.net` is blocked: Firefox then does not turn on its own DNS over HTTPS past
  the router.
- `pool.ntp.org` gets real addresses rather than a fakeip, so that the router's clock does not
  depend on the tunnels.
- `bootstrap` looks up the name of `dns.google` itself.
- The answers live for 60 seconds (`rewrite_ttl`).

Routing, the first rule that matches:

- `sniff` finds the protocol and the domain; BitTorrent goes directly.
- Ports 6001 and 6002 lead to WARP and to the VPS whatever the site: point a browser or one program
  at them to choose the exit by hand. `listener.interface` keeps them to the LAN.
- `tiktok` stands before the lists of the VPS because `ru-blocked-geo` has it too, and it should go
  through WARP.
- Everything else, `final`, goes directly.
- The rule-sets are downloaded through WARP (`default_http_client`), so that they arrive where
  GitHub is blocked.

Adblock's own rules in `rules` allow a site that a list blocks (`@@`, with `$important` over
everything else), block one name without its subdomains (`|name^`) and give a name in the LAN its
address (`$dnsrewrite`).

The cache and the statistics are in `/tmp`, that is, in memory: the router's flash is not worn, and
a reboot loses them.

The dashboard listens only on the router itself. To open it from a computer:

```sh
ssh -L 9090:127.0.0.1:9090 root@192.168.1.1
```

Ports 8443 and 9443 have to be open in the router's firewall for the WAN; without clients from
outside remove `vless-in` and `mtproxy-in`.

Checking and running are the same as in [Router](router.md#running).
