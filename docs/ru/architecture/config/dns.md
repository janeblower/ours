[English](../../../architecture/config/dns.md) | Русский

# Секция `dns`

Код: `modules/dns/dns/src/syntax.rs`, `crates/native-config/src/dns.rs`,
`crates/native-config/src/entity.rs` (шаг `dns` в `lower`).

DNS — единственная секция, которая влияет на другие части конфигурации: она даёт outbound'ам
резолверы, маршрутизатору — резолвер по умолчанию, а `dns.listen` порождает inbound'ы и
правило маршрутизации. Здесь — механизм этих связей; сам DNS — в
[модуле dns](../modules/dns.md).

## Объявления модуля

```rust
Provide::Section { key: "dns", kind: None, decode: syntax::section },
Provide::Source  { section: "dns", expand: syntax::listeners },
Provide::Schema  { name: "dns", schema: schema::dns },
```

`requires: ["router", "dial", "tls", "cache"]`: форму `match` DNS-правил читает
маршрутизатор — функция `dns_conditions` в точке `conditions` под ключом `dns`, её DNS-модуль
берёт через `Scope::extension` ([правила](rules.md)).

## Декодирование секции

`syntax::section` переводит нативную форму в `DNSOptions` sing-box:

- `upstreams` — карта по имени → `servers` с `tag`; `servers` в нативной форме — ошибка;
- `bootstrap` (у upstream'а или общий) → `domain_resolver` сервера; цель bootstrap'а должна
  быть задана IP-адресом или быть `local`; upstream с именем хоста без bootstrap — ошибка;
- `fakeip` → сервер типа `fakeip` с тегом `fakeip` (или свободным);
- `rules` — DNS-правила (с `fuse_options`, как у маршрута), позиции — в `Decoded::written`;
  условия по ответу (`match_response`, `response_*`) в `match` — ошибка: без `evaluate`, которого
  в YAML нет, они бы не совпали;
- поля кэша sing-box на уровне секции (`cache_capacity`, `disable_cache`, `disable_expire`,
  `optimistic`, `independent_cache`) — ошибка с указанием на `cache.*`;
- `listen` — проверяется (нужен порт), но читается источником, не секцией.

## Параметры фильтров: точка `dns_filter`

Модуль `dns` открывает точку `dns_filter`; модуль-фильтр добавляет в неё ключ (`adblock` —
`skip_adblock`). `syntax::skip_filter` снимает такие ключи с upstream'а и с `to` правила (до
`config::single`, так что `to: {upstream: x, skip_adblock: true}` допустим), значение — только
`true`/`false`. Отмеченные upstream'ы (по имени) и правила (по индексу) лежат в
`DNSOptions::skip_filter` — поле вне формы sing-box (`#[config(skip)]`); в отпечаток они входят
через часть `dns` (`components` добавляет их к `cold`), поэтому их изменение пересобирает
маршрутизатор DNS, но не серверы. Схема перечисляет ключи точки у upstream'ов и в `to`. Без
модуля-фильтра ключ — неизвестное поле.

## Резолверы outbound'ов: `gives`

Ведущие правила вида

```yaml
- match: {outbound: proxy}     # одно имя outbound'а или "*"
  to: {upstream: bootstrap-dns}
```

(`resolver_prefix`) — это не правила запросов, а выбор, каким upstream'ом outbound
разрешает имя своего сервера. Модуль снимает их с начала списка (до первого правила
другой формы, повтора outbound'а или `*`) и отдаёт как `Given`:

| `Given` | Адресат | Как загрузчик его применяет |
| --- | --- | --- |
| `{section: "outbounds", name: x, block: "domain_resolver"}` | outbound `x` | `Context::add_block` — блок `domain_resolver` сущности |
| `{section: "route", name: "", block: "default_domain_resolver"}` (`*`) | остальные outbound'ы | член `route.default_domain_resolver` при декодировании `route` ядром |

Значение — `DomainResolveOptions` (`server` + опции из `do: options`). Блок не пишут руками:
`route.default_domain_resolver` в тексте — ошибка с подсказкой, в схеме `dial` поля
`domain_resolver` нет. Потребитель видит связь как обычный блок: `ours_config::dial::options`
собирает `DialerOptions` из блока `dial` и блока `domain_resolver`.

Декодер блока `dial` (`modules/system/dial/src/block.rs`) отклоняет `domain_resolver` и
`domain_strategy`, написанные руками, с указанием на `dns.rules` с условием `outbound`, а
sing-box-имена `bind_interface`/`routing_mark` — с подсказкой нативного имени.

## Слушатели: `Source`

`syntax::listeners` (`Expand`) для каждого адреса `dns.listen` отдаёт:

- `Entity { section: "inbounds", name: unique("inbounds", "dns"), node: {direct: {listen: host:port}} }`
  (порт по умолчанию 53);
- одно `Entity { section: "route.rules", node: {match: {inbound: [dns, ...]}, to: hijack-dns} }`.

Загрузчик декодирует inbound'ы как написанные (`inbound`), помечает их `supplied = "dns"`
(видно проверкам через `Seen::supplied`), а правило ставит **первым** в `route.rules` — до
любого написанного правила. `Origin` у них — `dns.listen`.

## Части для reload

`components(dns)`: каждый сервер — `Part { kind: "dns-server", name: tag }`; остальное —
`Part { kind: "dns" }` (маршрутизатор DNS без серверов). Если `final` не задан, маршрутизатор
ссылается на первый сервер. Сервер `local` с `neighbor_domain` добавляет
`reads: [("route", "dhcp_lease_files")]` — изменение этого поля `route` пересобирает сервер.

Позиции (`dns::origins`): сервер — `dns.upstreams.<имя>` или `dns.fakeip`; правило —
`dns.rules[i]` с числом элементов; `dns.final`.

## Проверки снаружи

Модуль `tproxy` (`Provide::Check`) проверяет адреса inbound'ов с `supplied == "dns"` для
`auto_nft.dns` — пример проверки, которая видит сущности другого модуля только через `View`.
