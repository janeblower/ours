[English](../../../usage/config/rule-sets.md) | Русский

# `rule_sets` — наборы условий

Rule-set — именованный набор условий, на который правила `route` и `dns` ссылаются условием
`rule_set: <имя>`. Набор совпадает, если совпало хотя бы одно его правило.

```yaml
rule_sets:
  ads:
    remote:
      url: https://example.org/ads.srs
      update: 24h
      via: proxy
  local-nets:
    file: local-nets.json
  ru:
    inline:
      - domain_suffix: [ru, su, рф]
      - ip_cidr: 77.88.8.0/24

route:
  rules:
    - match:
        rule_set: ads
      to: block
    - match:
        rule_set: [ru, local-nets]
      to:
        outbound: direct
  final:
    outbound: proxy
```

Ключ — имя набора; поля `tag` нет. Источник — ровно один из ключей `remote`, `file`, `inline`.
Поля, которые есть только у источника, пишутся внутри его блока: `update` рядом с `remote` —
ошибка ``` `update` belongs inside the `remote` block ```.

## Источники

### `inline`

Список условий прямо в конфигурации. Каждый элемент — отдельное правило набора, внутри него
условия сочетаются по тем же правилам, что в `match`, включая `any`, `all`, `not`:

```yaml
rule_sets:
  work:
    inline:
      - domain_suffix: corp.example
      - all:
          - ip_cidr: 10.20.0.0/16
          - port: [443, 8443]
```

Поля `format` у `inline` нет.

### `file`

Файл на диске: `file: <путь>` или блок `file: {path, format, category}`. При изменении файла набор
перечитывается без перезагрузки конфигурации; файл, записанный заново теми же байтами, обновлением
не считается. Если новое содержимое не читается, остаются прежние правила.

### `remote`

URL, откуда набор скачивается: `remote: <url>` или блок с `url` и полями загрузки.

| Поле блока `remote` | Смысл | По умолчанию |
|---|---|---|
| `url` | Адрес набора | обязателен |
| `format` | См. [ниже](#формат-format) | по окончанию `url` |
| `category` | Коды файла `.dat`, см. [ниже](#базы-v2rayxray-dat) | обязателен для `dat` |
| `update` | Как часто скачивать заново | `24h` |
| `via` | Выход или группа, через которую скачивать | см. ниже |
| `http_client` | Имя клиента из [`http_clients`](http-clients.md) или его описание на месте | |
| `initial_path` | Файл с содержимым на первый запуск, пока ничего не скачано | |

Через что идёт загрузка, по порядку: `http_client`, затем `via`, затем
`route.default_http_client`, иначе — выход из `route.final`. `via` и `http_client` вместе — ошибка.

Скачанный набор сохраняется в [`cache`](cache.md), если он включён. При старте набор
берётся из кэша, и следующая загрузка ждёт, пока истечёт `update` с прошлой. Если кэша нет,
правила берутся из `initial_path` (если он задан) и набор сразу скачивается. Повторная загрузка
спрашивает сервер, изменился ли файл (ETag). Неудачная загрузка оставляет прежние правила и
повторяется через 5 с, 30 с, 5 мин, затем каждые 30 мин (но не реже `update`), а каждая загрузка
обрывается, если сервер молчит 30 с. Если при старте нет ни кэша, ни `initial_path`, а скачать
набор не удалось, ours всё равно запускается: набор пуст (ничего не матчит), пока загрузка не
удастся. sing-box в этом случае не стартует.

## Формат: `format`

| Значение | Что это |
|---|---|
| `binary` | Двоичный формат sing-box (`.srs`) |
| `source` | JSON-формат rule-set'а sing-box (`{"version": …, "rules": […]}`) |
| `dat` | База V2Ray/Xray `geosite.dat` или `geoip.dat`; правила берутся из кодов `category` |

Для `file` и `remote` формат выводится из окончания пути: `.srs` — `binary`, `.json` — `source`,
`.dat` — `dat`. Иначе его нужно указать явно:

```yaml
rule_sets:
  ads:
    remote:
      url: https://example.org/lists/ads
      format: binary
```

## Базы V2Ray/Xray (`.dat`)

`geosite.dat` и `geoip.dat` (protobuf `routercommon` v2fly, их же читает Xray) — списки кодов:
у кода `geosite` — домены, у кода `geoip` — префиксы адресов. Набор берёт из файла коды,
перечисленные в `category`, и матчится тем же движком, что `.srs`:

```yaml
rule_sets:
  geosite-cn:
    file:
      path: /usr/share/xray/geosite.dat
      category: cn
  ads:
    remote:
      url: https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat
      format: dat
      category: [category-ads-all, google@ads]
  geoip-private:
    file:
      path: /usr/share/xray/geoip.dat
      category: private

route:
  rules:
    - match:
        geosite: cn        # то же, что rule_set: geosite-cn
      to:
        outbound: direct
```

`category` — строка или список. Каждый код пишется, как в Xray после `geosite:` и `geoip:`:

| Запись | Что берётся |
|---|---|
| `cn` | Все записи кода; регистр не важен |
| `google@cn` | Домены кода, у которых есть атрибут `cn`; `google@cn@ads` — оба атрибута |
| `!cn` | Для `geoip`: адреса вне префиксов кода (как `geoip:!cn` в Xray) |

Домены `geosite` становятся условиями набора по своему типу: `full` — `domain`, `domain` —
`domain_suffix`, `keyword` — `domain_keyword`, `regexp` — `domain_regex` (синтаксис Rust `regex`,
как у `domain_regex`). Все домены и префиксы кодов собираются в одно правило; код `geoip` с
`!` (или с `reverse_match` в файле) — отдельное правило с `invert`. Код, которого нет в файле, —
ошибка загрузки; атрибуты, которым ничего не соответствует, дают пустой набор.

Сокращения `geosite: <x>` и `geoip: <x>` в `match` ссылаются на набор `geosite-<x>` и
`geoip-<x>` — его по-прежнему нужно объявить в `rule_sets`.

Файл читается целиком при каждой загрузке, а remote-набор хранит в `cache_file` весь скачанный
`.dat`. Для многих кодов одной базы удобнее один `file`, или заранее
`ours rule-set convert -t dat` в `.srs` ([Командная строка](../cli.md#rule-set)).

## Условия внутри набора

| Условие | Смысл |
|---|---|
| `domain`, `domain_suffix`, `domain_keyword`, `domain_regex` | Домен назначения |
| `ip_cidr`, `source_ip_cidr` | IP назначения и источника |
| `port`, `port_range`, `source_port`, `source_port_range` | Порты |
| `network` | `tcp` или `udp` |
| `query_type` | Тип DNS-запроса (действует в `dns.rules`) |
| `process_name`, `process_path`, `process_path_regex` | Локальный процесс |
| `network_type` | Тип текущей сети |

Описания — [Условия](route/conditions.md). Остального в наборе нет: `inbound`, `protocol`,
`rule_set` внутри набора — ошибка. `package_name*`, `wifi_*`, `network_is_*`,
`network_interface_address`, `default_interface_address` не поддерживаются: набор с ними не
загружается.

`rule_set_ip_cidr_match_source: true` в правиле, ссылающемся на набор, заставляет `ip_cidr`
набора проверять IP источника.

## Обновление и живые соединения

Когда remote- или file-набор меняется, соединения, маршрут которых зависел от этого набора,
проверяются заново и обрабатываются по политике [`reload`](reload.md): по умолчанию те, кто теперь
пошёл бы в другой выход, закрываются (TCP) или переводятся (UDP).
