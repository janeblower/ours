[English](../../../../usage/config/dns/upstreams.md) | Русский

# Upstream'ы DNS

`dns.upstreams` — карта «имя → upstream». Вид upstream'а — ключ, ровно один:

| Ключ | Что это | Значение ключа |
|---|---|---|
| `udp` | DNS по UDP | адрес сервера, порт по умолчанию 53 |
| `tcp` | DNS по TCP | адрес, порт 53 |
| `dot` | DNS over TLS | адрес, порт 853 |
| `https` | DNS over HTTPS | адрес, порт 443 |
| `quic` | DNS over QUIC | адрес, порт 853 |
| `h3` | DNS over HTTP/3 | адрес, порт 443 |
| `local` | Системный резолвер: `/etc/hosts`, затем серверы `/etc/resolv.conf` | блок настроек или пусто |
| `hosts` | Ответы из hosts-файлов и списка в конфигурации | блок настроек |
| `mdns` | Multicast DNS в локальной сети | блок настроек или пусто |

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
| `path` | `https`, `h3` | Путь запроса; по умолчанию `/dns-query` |
| `method` | `https`, `h3` | `POST` (по умолчанию) или `GET` |
| `headers` | `https`, `h3` | Дополнительные заголовки |
| `skip_adblock` | все | `true` — запросы к нему не фильтрует [`adblock`](../adblock.md#где-adblock-не-применяется); поле есть, только если модуль в сборке |

`via` — способ доставки самого запроса, а не настройка выхода: upstream с `via: proxy` спрашивает
сервер через `proxy`.

### `local`

| Поле | Смысл |
|---|---|
| `prefer_go` | Принимается для совместимости; поведение не меняет, `check` предупреждает |
| `neighbor_domain` | Суффиксы вида `.lan`: имена клиентов из аренды DHCP (`route.dhcp_lease_files`) в этих зонах отвечаются их адресами. Значение без ведущей точки — ошибка |

Запросы к link-local зонам (`.local`) `local` передаёт в mDNS.

### `hosts`

| Поле | Смысл |
|---|---|
| `path` | Hosts-файлы; перечитываются при изменении. По умолчанию `/etc/hosts` |
| `predefined` | Карта «домен → адрес или список адресов» |

### `mdns`

| Поле | Смысл |
|---|---|
| `interface` | Интерфейсы для запросов; по умолчанию все подходящие |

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
