[English](../../../../usage/config/route/actions.md) | Русский

# Действия правил

## `to` — конечные действия

После `to` правила больше не проверяются.

| Запись | Что происходит |
|---|---|
| `to: {outbound: <имя>}` | Соединение уходит в выход |
| `to: {group: <имя>}` | Соединение уходит в группу, группа выбирает участника |
| `to: block` | Отказ: TCP-соединение сбрасывается (RST), UDP-поток закрывается |
| `to: {block: drop}` | Отказ «молча»: TCP-соединение закрывается без RST, UDP-поток закрывается |
| `to: {block: default}` | То же, что `to: block` |
| `to: hijack-dns` | Соединение обслуживает встроенный DNS: запросы из него отвечаются по [`dns.rules`](../dns/rules.md) |
| `to: bypass` | Мимо процесса: такое назначение `auto_nft` не перехватывает, его маршрутизирует ядро |

```yaml
- match:
    domain_suffix: ads.example.org
  to: block
- match:
    port: 25
  to:
    block: drop
- match:
    domain_suffix: example.org
  to:
    outbound: proxy
```

Имя без вида (`to: proxy`) — ошибка: вид пишется явно, `outbound:` или `group:`.

Для соединения, уже пришедшего в процесс, `block` сбрасывает TCP (RST), а `block: drop` закрывает
его без RST. В DNS при `auto_nft` разница такая: на домен, все пути которого ведут в отказ, при
`block` клиент получает ответ REFUSED, при `block: drop` — не получает ответа.

`block: reply` принимается, но для TCP и UDP не поддерживается: TCP сбрасывается (RST), UDP-поток
закрывается, а в журнал пишется ошибка.

`to: bypass` имеет смысл вместе с `auto_nft` у входа `tproxy`: назначения, для которых все пути по
правилам ведут в `bypass` или в простой `direct`, не заводятся в процесс. Если такое соединение
всё же пришло в процесс, правило с `bypass` пропускается, и проверка идёт дальше. При
`final: bypass` такое соединение уходит напрямую: загрузчик добавляет для него простой выход
`direct` с именем `bypass`.

## `do` — промежуточные действия

После `do` проверка продолжается со следующего правила.

### Сниффинг: `sniff`

Читает начало соединения и определяет протокол, домен (SNI у TLS и QUIC, `Host` у HTTP) и
клиента. После этого начинают работать условия `protocol`, `client` и доменные условия для
соединений на IP-адрес. Адрес назначения не меняется: соединение идёт туда же, куда шло.

```yaml
- do: sniff
- match:
    network: udp
  do:
    sniff:
      protocols: [tls, http, quic]
      timeout: 300ms
```

| Поле | Смысл | По умолчанию |
|---|---|---|
| `protocols` | Какие протоколы распознавать: `tls`, `http`, `quic`, `dns`, `stun`, `bittorrent`, `dtls`, `ssh`, `rdp`, `ntp` | все |
| `timeout` | Сколько ждать первых данных | `300ms` |

`dns` распознаёт DNS-запросы и в TCP, и в UDP.

Сниффинг пропускается на портах, где первым говорит сервер (например SMTP), и для соединения,
уже прошедшего сниффинг.

### Резолв: `resolve`

Резолвит домен назначения встроенным DNS, чтобы следующие правила с `ip_cidr` и `ip_is_private`
видели IP-адрес.

```yaml
- do: resolve
- match:
    ip_cidr: 10.0.0.0/8
  to:
    outbound: direct
```

| Поле | Смысл |
|---|---|
| `strategy` | `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only` |
| `cache` | `false` — не брать ответ из кэша; `{optimistic: false}` — не отвечать устаревшими записями кэша |
| `rewrite_ttl` | Заменить TTL ответа |
| `timeout` | Таймаут запроса |
| `client_subnet` | Подсеть для EDNS Client Subnet |

Upstream здесь не указывается (поле `server` — ошибка): его выбирают [`dns.rules`](../dns/rules.md)
по условию `outbound`.

### Параметры соединения: `options`

Задаёт параметры, с которыми соединение будет установлено, когда получит маршрут.

```yaml
- match:
    network: udp
    port: 443
  do:
    options:
      udp:
        timeout: 30s
```

| Поле | Смысл |
|---|---|
| `override` | Соединяться с этим `host:port` вместо исходного; `":53"` — подменить только порт |
| `interfaces` | Через какие сети соединяться: блок `{strategy, type, fallback}`, как [`dial.interfaces`](../../blocks/dial.md#interfaces) |
| `fallback_delay` | Пауза перед запасным вариантом, длительность (`300ms`) |
| `udp` | UDP соединения: `timeout` — время простоя потока до закрытия; `connect` — подключённый UDP-сокет; `disable_domain_unmapping` — не подменять адрес в ответах обратно на домен |
| `tls` | `fragment: {packet, record, fallback_delay}` и `spoof: {sni, method}`, как в блоке [`tls`](../../blocks/tls.md) выхода |
| `reload` | Политика перезагрузки для таких соединений: `reroute_changed`, `keep`, `close` — см. [`reload`](../reload.md) |

Имена sing-box (`override_address`, `udp_timeout`, `network_strategy`, `tls_fragment`, …) —
ошибка с подсказкой, куда поле переехало: `` `udp_timeout` is `udp.timeout` ``.

Пустой `options` — ошибка. Несколько `do: options` подряд дополняют друг друга, последнее значение
поля побеждает.

`tls.fragment` и `tls.spoof` принимаются разбором, но конфигурация с ними не загружается: ещё не
реализованы (`tls.fragment: not implemented yet`).

Чтобы параметры относились только к одному маршруту, поставьте `do: options` вплотную перед
правилом `to` с тем же `match` — см. [Правила](rules.md#do-options-перед-to).
