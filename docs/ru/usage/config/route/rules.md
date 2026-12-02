[English](../../../../usage/config/route/rules.md) | Русский

# Правила маршрутизации

`route.rules` — список правил. Правило — условие `match` и ровно одно действие: `do` или `to`.

```yaml
route:
  rules:
    - match:
        domain_suffix: example.org
        port: 443
      to:
        outbound: proxy
  final:
    outbound: direct
```

| Ключ | Смысл |
|---|---|
| `match` | Условия. Без `match` правило срабатывает для любого соединения |
| `to` | Конечное действие: куда отправить соединение. Дальше правила не проверяются |
| `do` | Промежуточное действие: выполняется, и проверка продолжается со следующего правила |

`do` и `to` в одном правиле — ошибка, как и правило без них. Других ключей у правила нет:
`action`, `outbound`, `type`, `mode`, `invert` из sing-box — ошибка с подсказкой.

Правило с `to` без `match` забирает все соединения, и правила после него и `final` не срабатывают
никогда: `check` и запуск предупреждают об этом. Такое правило — это `final`: его `to` пишется туда.

Действия — [Действия](actions.md), условия — [Условия](conditions.md).

## Как сочетаются условия

- Разные условия одного `match` — все должны выполниться (И).
- Несколько значений одного условия — достаточно одного (ИЛИ): `port: [80, 443]`.
- Некоторые условия образуют группы, которые объединяются по ИЛИ, как в sing-box: адрес
  назначения (`domain*`, `ip_cidr`, `ip_is_private`), `source_ip_cidr`/`source_ip_is_private`,
  `source_port`/`source_port_range` и `port`/`port_range`. Например, `domain_suffix` и `ip_cidr`
  в одном `match` совпадают, если совпало любое из них.

```yaml
- match:
    network: tcp
    port: [80, 443]
    domain_suffix: [example.org, example.net]
  to:
    outbound: proxy
```

## Логика: `any`, `all`, `not`

Сложные условия собираются явными узлами. Узел стоит в `match` один: остальные условия
пишутся внутрь него.

| Узел | Смысл |
|---|---|
| `any: [ … ]` | Хотя бы одно из условий (ИЛИ) |
| `all: [ … ]` | Все условия (И) |
| `not: { … }` | Отрицание |

```yaml
- match:
    any:
      - port: 853
      - all:
          - network: udp
          - port: 443
          - not:
              domain_suffix: example.org
  to: block
```

- Узлы вкладываются друг в друга на любую глубину.
- Пустой `any`/`all` и `not` без условий — ошибка.
- `rule_set` можно писать внутри любого узла.

## `do: options` перед `to`

Параметры соединения (`do: options`, см. [Действия](actions.md#параметры-соединения-options))
можно применить к маршруту одного правила: напишите `do: options` и сразу за ним правило с `to`
и тем же самым `match`. Такая пара — одно правило. Её `to` должен быть `outbound`, `group` или
`bypass`; с `block` или `hijack-dns` это ошибка загрузки.

```yaml
- match:
    domain_suffix: example.org
  do:
    options:
      udp:
        timeout: 5m
- match:
    domain_suffix: example.org
  to:
    outbound: proxy
```

Если следующее правило не `to` или его `match` отличается, `do: options` — обычное
промежуточное действие: параметры запоминаются и действуют для всех правил ниже, пока
соединение не получит маршрут.

## Порядок и номера

Правила проверяются в порядке записи. В `explain`, журнале и дашборде правило называется
`rule[N]` — номер в списке, по которому идёт маршрутизатор: пара `do: options` + `to` считается
одним правилом, а если включён `dns.listen`, перед вашими правилами стоит ещё одно —
перенаправление запросов с его входов в `hijack-dns`.

## Пример

```yaml
groups:
  main:
    members: [proxy-de, proxy-nl, direct]

rule_sets:
  ru:
    inline:
      - domain_suffix: [ru, su, рф]

route:
  rules:
    - match:
        inbound: local
      do:
        sniff:
          timeout: 300ms
    - match:
        any:
          - protocol: dns
          - port: 53
      to: hijack-dns
    - match:
        protocol: bittorrent
      to:
        outbound: direct
    - match:
        rule_set: ru
      to:
        outbound: direct
    - match:
        ip_is_private: true
      to:
        outbound: direct
  final:
    group: main

inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080

outbounds:
  direct:
    direct:
  proxy-de:
    trojan:
      server: de.example.com:443
      password: secret
      tls:
        sni: de.example.com
  proxy-nl:
    trojan:
      server: nl.example.com:443
      password: secret
      tls:
        sni: nl.example.com
```
