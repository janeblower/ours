[English](../../../../usage/config/dns/README.md) | Русский

# `dns` — DNS

Встроенный DNS решает две задачи:

- отвечает клиентам — на запросы, перехваченные правилом `to: hijack-dns`, и на запросы к своим
  слушателям `dns.listen`;
- резолвит имена для самого прокси: адреса серверов выходов, домены назначения у `direct`,
  `do: resolve` в правилах, адреса для проб и загрузок.

```yaml
outbounds:
  direct:
    direct:
  proxy:
    trojan:
      server: proxy.example.com:443
      password: secret
      tls:
        sni: proxy.example.com

dns:
  upstreams:
    router:
      udp: 192.168.1.1
    remote:
      https: 1.1.1.1
      via: proxy
  rules:
    - match:
        outbound: "*"
      to:
        upstream: router
    - match:
        domain_suffix: lan
      to:
        upstream: router
  final:
    upstream: remote
  cache:
    capacity: 4096
    optimistic: true

route:
  rules:
    - match:
        protocol: dns
      to: hijack-dns
  final:
    outbound: proxy
```

Первое правило задаёт резолвер для серверов выходов, см.
[Резолверы для выходов](rules.md#резолверы-для-выходов).

## Разделы

- [Upstream'ы](upstreams.md) — к кому обращаться: UDP, TCP, DoT, DoH, DoQ, DoH3, системный
  резолвер, hosts, mDNS; `via` и `bootstrap`.
- [Правила](rules.md) — какой upstream отвечает на какой запрос; резолверы для выходов.
- [Fakeip и слушатели](fakeip.md) — пул поддельных адресов и собственные DNS-входы `listen`.

## Поля секции

| Поле | Смысл |
|---|---|
| `upstreams` | Upstream'ы по именам |
| `bootstrap` | Upstream для имён самих upstream'ов — см. [Upstream'ы](upstreams.md#bootstrap) |
| `rules` | Правила |
| `final` | `upstream: <имя>` — кто отвечает, если ни одно правило `to` не сработало. Обязателен, если есть upstream'ы |
| `fakeip` | Пул fakeip |
| `listen` | Адреса собственных DNS-слушателей |
| `cache` | Кэш ответов, см. ниже |
| `strategy` | Какие адреса возвращать при резолве для прокси: `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only` |
| `timeout` | Таймаут запроса к upstream'у; по умолчанию `10s` |
| `client_subnet` | Подсеть EDNS Client Subnet для всех запросов: `203.0.113.0/24` или адрес |
| `reverse_mapping` | Запоминать, какой домен дал какой адрес, чтобы соединения на этот адрес получали домен для правил `route` |

## Кэш: `cache`

| Поле | Смысл | По умолчанию |
|---|---|---|
| `capacity` | Сколько ответов хранить; меньше 1024 не бывает (`check` предупреждает) | 1024 |
| `optimistic` | Отвечать устаревшей записью и обновлять её в фоне: `true` или блок `{enabled: true, timeout: 1d}` (сколько ещё можно отдавать устаревшее; по умолчанию `3d`). Нужен кэш: с `disabled` или `disable_expire` — ошибка загрузки | выкл. |
| `disabled` | Не кэшировать вовсе | `false` |
| `disable_expire` | Не учитывать TTL: записи живут, пока их не вытеснят | `false` |

Кэш у каждого upstream'а свой: один и тот же домен у разных upstream'ов может иметь разные ответы.
Поля sing-box на уровне секции (`cache_capacity`, `disable_cache`, `disable_expire`,
`optimistic`, `independent_cache`) — ошибка с указанием на поле `cache` (``dns:
`cache_capacity` is `cache.capacity` ``).
Сохранять ответы между перезапусками можно через `cache.store: [dns]`
([cache](../cache.md)).

## Без секции `dns`

Без секции (или без `upstreams`) все запросы — и для прокси, и перехваченные `hijack-dns` —
отвечает системный резолвер, как upstream `local`.

## Проверка

`ours explain --dns example.com --type AAAA -c config.yaml` показывает, какие DNS-правила
сработали бы ([Командная строка](../../cli.md#dns-запрос)).
