[English](../../../../usage/config/dns/rules.md) | Русский

# Правила DNS

`dns.rules` выбирают, какой upstream отвечает на запрос. Устройство то же, что у правил
[`route`](../route/rules.md): `match` и ровно одно из `do` или `to`, логика через `any`, `all`,
`not`. Правило без `match` срабатывает всегда. Если ни одно `to` не сработало, отвечает
`dns.final`.

```yaml
rule_sets:
  ru:
    inline:
      - domain_suffix: [ru, su]

dns:
  upstreams:
    router:
      udp: 192.168.1.1
    remote:
      https: 1.1.1.1
      via: proxy
  rules:
    - match:
        query_type: HTTPS
      to: block
    - match:
        any:
          - domain_suffix: lan
          - rule_set: ru
      to:
        upstream: router
  final:
    upstream: remote
```

## Откуда приходят запросы

- **Клиентские** — из соединений, отправленных в `to: hijack-dns`, и с собственных слушателей
  [`dns.listen`](fakeip.md#слушатели-listen).
- **Внутренние** — сам прокси резолвит имя: сервер выхода, домен назначения, `do: resolve`,
  адреса для проб групп, загрузок rule-set'ов и подписок.

Оба вида проходят один список правил. Условия по входу и источнику (`inbound`, `source_*`)
совпадают только у клиентских запросов, условие `outbound` — только у внутренних.

## Условия

Все [условия правил `route`](../route/conditions.md), кроме `client`, и ещё:

| Условие | Совпадает, если |
|---|---|
| `query_type` | Тип запроса: `A`, `AAAA`, `HTTPS`, … или номер |
| `query_client_subnet` | Запрос несёт EDNS Client Subnet из этих подсетей |
| `query_dnssec` | `true`: запрос просит DNSSEC |
| `outbound` | Внутренний запрос сделан для этого выхода; допустим glob, `*` — любой выход |

Доменные условия проверяют спрашиваемое имя. Условий по ответу (`match_response`,
`response_rcode`, `response_answer`, `response_ns`, `response_extra`) нет: правило выбирает
upstream до ответа, и такое условие — ошибка загрузки.

В `outbound` пишутся имена выходов, а не групп: группа сама ничего не резолвит. Для выхода внутри
группы условие видит имя этого выхода.

## Действия

| Запись | Смысл |
|---|---|
| `to: {upstream: <имя>}` | Ответить этим upstream'ом |
| `to: {upstream: <имя>, skip_adblock: true}` | То же, без фильтра [`adblock`](../adblock.md#где-adblock-не-применяется) |
| `to: block` | Ответ REFUSED |
| `to: {block: drop}` | Не отвечать |
| `do: fakeip` | Пометить запрос: клиент получит адрес из пула — см. [Fakeip](fakeip.md) |
| `do: {options: {…}}` | Параметры запроса, обработка продолжается |

Параметры `options`:

| Поле | Смысл |
|---|---|
| `strategy` | `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only` |
| `timeout` | Таймаут |
| `cache` | `false` — не брать из кэша; `{optimistic: false}` — не отвечать устаревшим |
| `rewrite_ttl` | Заменить TTL ответа |
| `client_subnet` | Добавить EDNS Client Subnet |
| `remove_client_subnet` | Убрать EDNS Client Subnet клиента |

Как и в `route`, `do: options` вплотную перед `to` с тем же `match` относится только к этому `to`.
Только в такой паре допустимы ещё два поля:

| Поле | Смысл |
|---|---|
| `race` | Не ждать ответа: продолжить проверку следующих правил; побеждает первый пришедший ответ конечного правила |
| `speculative` | Используется вместе с предшествующим правилом `race` |

```yaml
dns:
  upstreams:
    router:
      udp: 192.168.1.1
    remote:
      https: 1.1.1.1
  rules:
    - match:
        domain_suffix: example.org
      do:
        options:
          strategy: ipv4_only
          rewrite_ttl: 300
    - match:
        domain_suffix: example.org
      to:
        upstream: router
  final:
    upstream: remote
```

## Резолверы для выходов

Как выход резолвит имя своего сервера, задают правила **в начале** списка вида
`match: {outbound: <имя>}` + `to: {upstream: …}` (можно с `do: options` перед ними):

```yaml
outbounds:
  direct:
    direct:
  wg-kernel:
    direct:
    dial:
      interface: wg0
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
    wg-dns:
      udp: 10.8.0.1
      via: wg-kernel
    remote:
      https: 1.1.1.1
      via: proxy
  rules:
    - match:
        outbound: wg-kernel
      to:
        upstream: wg-dns
    - match:
        outbound: "*"
      to:
        upstream: router
    - match:
        domain_suffix: corp.example
      to:
        upstream: wg-dns
  final:
    upstream: remote

route:
  final:
    outbound: proxy
```

- Каждое такое ведущее правило с точным именем выхода делает upstream резолвером этого выхода.
  `outbound: "*"` — резолвер всех остальных выходов. Запросы этих выходов идут прямо в upstream,
  остальные правила их не видят.
- Ведущая часть заканчивается на первом правиле другого вида, на повторе имени или после `*`.
- Правило с `outbound` дальше по списку — обычное правило: внутренний запрос доходит до него по
  порядку.
- Выход без резолвера резолвит имя по всему списку правил с `outbound`, равным своему имени, и
  `final`.

Метка `fakeip` на внутренние запросы не действует: прокси всегда получает настоящий адрес.

Если upstream резолвера сам ходит через тот же выход (`via`), запрос не сможет выполниться — 
следите, чтобы резолвер сервера прокси шёл напрямую или через другой выход.
