[English](../../../usage/examples/router-full.md) | Русский

# Роутер со своими выходами

Конфигурация работающего роутера на OpenWrt, в которой заменены ключи, адреса, домены и внешние
порты. В отличие от страницы [Роутер](router.md), подписки здесь нет: всё идёт напрямую, кроме
сайтов из списков, а они выходят через один из двух туннелей WireGuard — свой VPS или Cloudflare WARP.

Что в ней есть:

- [`tproxy`](../protocols/tproxy.md) с `auto_nft` для LAN и самого роутера, DNS с
  [fakeip](../config/dns/fakeip.md);
- два endpoint'а [`wireguard`](../protocols/wireguard.md) с [обфускацией AmneziaWG](../protocols/wireguard.md#awg);
- [`adblock`](../config/adblock.md) на всю сеть;
- два прокси-порта для LAN, которые всегда ведут в определённый туннель;
- вход к выходам домашней сети снаружи: [VLESS](../protocols/vless.md) с REALITY поверх
  [XHTTP](../transports/xhttp.md) и [MTProxy](../protocols/mtproto.md) для Telegram;
- [дашборд](../dashboard.md) со входом по паролю.

Модули ядра и бинарь те же, что на странице [Роутер](router.md); для TUN-устройства WireGuard в
OpenWrt нужен ещё `kmod-tun`.

## Конфигурация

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

## Что заменить

| Что | Откуда взять |
|---|---|
| `admin.users[].password_hash` | `ours generate password-hash` |
| `uuid` пользователей VLESS | `ours generate uuid` |
| `reality.private_key`, `short_id` | `ours generate reality-keypair`, `ours generate rand 8 --hex` |
| `secret` у MTProxy | `ours generate rand 16 --hex` |
| `sni`, `handshake.server`, `fallbacks` | чужой сайт, доступный оттуда, где находятся клиенты |
| `endpoints.vps` | конфигурация клиента с вашего сервера WireGuard или AmneziaWG; `s1`, `s2` и `h1`–`h4` должны совпадать с серверными, для обычного WireGuard уберите `awg` |
| `endpoints.warp` | ключи и адреса вашей регистрации WARP |
| `br-lan` | интерфейс LAN |
| `office`, `office.example.com` | сеть со своим DNS-сервером; если её нет, уберите upstream и его правило |

## Как это работает

DNS:

- Запросы устройств перехватываются на `:1053`, поэтому порт 53 остаётся за dnsmasq. У него
  спрашиваются имена без точек, `lan` и обратные зоны локальной сети.
- `use-application-dns.net` заблокирован: тогда Firefox не включает свой DNS over HTTPS в обход
  роутера.
- `pool.ntp.org` получает настоящие адреса, а не fakeip, чтобы часы роутера не зависели от туннелей.
- `bootstrap` ищет имя самого `dns.google`.
- Ответы живут 60 секунд (`rewrite_ttl`).

Маршрутизация, по первому подошедшему правилу:

- `sniff` определяет протокол и домен; BitTorrent идёт напрямую.
- Порты 6001 и 6002 ведут в WARP и на VPS для любого сайта: укажите их браузеру или отдельной
  программе, чтобы выбрать выход вручную. `listener.interface` оставляет их только для LAN.
- `tiktok` стоит раньше списков VPS, потому что он есть и в `ru-blocked-geo`, а идти должен через
  WARP.
- Всё остальное, `final`, идёт напрямую.
- Наборы условий загружаются через WARP (`default_http_client`), чтобы они приходили и там, где
  GitHub заблокирован.

Свои правила adblock в `rules` разрешают сайт, который блокирует список (`@@`, с `$important` —
поверх всего остального), блокируют одно имя без поддоменов (`|имя^`) и дают имени в LAN его адрес
(`$dnsrewrite`).

Кэш и статистика лежат в `/tmp`, то есть в памяти: флеш роутера не изнашивается, а перезагрузка их
стирает.

Дашборд слушает только на самом роутере. Открыть его с компьютера:

```sh
ssh -L 9090:127.0.0.1:9090 root@192.168.1.1
```

Порты 8443 и 9443 нужно открыть в файрволе роутера для WAN; если клиентов снаружи нет, уберите
`vless-in` и `mtproxy-in`.

Проверка и запуск — как на странице [Роутер](router.md#запуск).
