[English](../../../../usage/config/dns/upstreams.md) | Русский

# Upstream'ы DNS

`dns.upstreams` — карта «имя → upstream». Вид upstream'а — ключ, ровно один:

| Ключ | Что это | Значение ключа |
|---|---|---|
| [`udp`](upstreams/udp.md) | DNS по UDP | адрес сервера, порт по умолчанию 53 |
| [`tcp`](upstreams/tcp.md) | DNS по TCP | адрес, порт 53 |
| [`dot`](upstreams/dot.md) | DNS over TLS | адрес, порт 853 |
| [`https`](upstreams/https.md) | DNS over HTTPS | адрес, порт 443 |
| [`quic`](upstreams/quic.md) | DNS over QUIC | адрес, порт 853 |
| [`h3`](upstreams/h3.md) | DNS over HTTP/3 | адрес, порт 443 |
| [`local`](upstreams/local.md) | Системный резолвер: `/etc/hosts`, затем серверы `/etc/resolv.conf` | блок настроек или пусто |
| [`hosts`](upstreams/hosts.md) | Ответы из hosts-файлов и списка в конфигурации | блок настроек |
| [`mdns`](upstreams/mdns.md) | Multicast DNS в локальной сети | блок настроек или пусто |

Адрес — `хост` или `хост:порт`: `1.1.1.1`, `[2606:4700:4700::1111]:53`, `dns.google`.
DNS over TLS называется `dot`, потому что `tls` — блок настроек TLS рядом с ним.

```yaml
dns:
  upstreams:
    router:
      udp: 192.168.1.1
    cloudflare:
      https: 1.1.1.1
      tls:
        sni: cloudflare-dns.com
    google:
      dot: dns.google
      bootstrap: router
    system:
      local:
    lan-hosts:
      hosts:
        predefined:
          nas.lan: [192.168.1.10]
          printer.lan: 192.168.1.20
  final:
    upstream: cloudflare
```

## Поля рядом с видом

| Поле | Для | Смысл |
|---|---|---|
| `via` | все сетевые | Выход или группа, через которую идут запросы. Без него — напрямую |
| `bootstrap` | заданных именем | Чем резолвить имя самого сервера — см. ниже |
| `tls` | `dot`, `https`, `quic`, `h3` | Настройки TLS — блок [tls](../../blocks/tls.md) выхода |
| `dial` | сетевые | Параметры сокета — блок [dial](../../blocks/dial.md) (`interface`, `fwmark`, `connect_timeout`, …) |
| `skip_adblock` | все | `true` — запросы к нему не фильтрует [`adblock`](../adblock.md#где-adblock-не-применяется); поле есть, только если модуль в сборке |

`path` и `headers` — поля [`https`](upstreams/https.md) и [`h3`](upstreams/h3.md), `method` — только `https`.

`via` — способ доставки самого запроса, а не настройка выхода: upstream с `via: proxy` спрашивает
сервер через `proxy`.

## `bootstrap`

Upstream, заданный именем (`https: dns.google`), должен как-то узнать адрес своего сервера. Это
делает bootstrap-upstream, напрямую, без `dns.rules`:

```yaml
dns:
  upstreams:
    router:
      udp: 192.168.1.1
    google:
      https: dns.google
    adguard:
      quic: dns.adguard-dns.com
      bootstrap:
        upstream: router
        strategy: ipv4_only
  bootstrap: router
  final:
    upstream: google
```

- `dns.bootstrap` действует на все upstream'ы, заданные именем; поле `bootstrap` у upstream'а его
  заменяет.
- Значение — имя upstream'а или блок `upstream:` с параметрами запроса: `strategy`, `timeout`,
  `cache` (`false` или `{optimistic: false}`), `rewrite_ttl`, `client_subnet`.
- Bootstrap-upstream сам должен быть задан IP-адресом или быть `local`: цепочек и циклов нет.
- Upstream, заданный именем, без bootstrap — ошибка загрузки.

## Неподдерживаемые виды

`dhcp`, `resolved`, `tailscale` и другие виды sing-box — ошибка: допустимы только перечисленные
выше.
