[English](../../../architecture/config/envelope.md) | Русский

# Конверт документа

Код: `crates/native-config/src/entity.rs`, `crates/native-config/src/rules.rs`,
`crates/native-config/src/dns.rs`, `crates/kernel/src/modules.rs` (`own`).

Конверт — то, что загрузчик разбирает сам, не отдавая модулю: форма верхнего уровня, форма
сущностей, имена и ссылки, на которые опираются все модули. Всё внутри блоков — дело модулей.

## Верхний уровень

Список ключей фиксирован в загрузчике (`TOP_LEVEL` в `entity.rs`):

| Ключ | Кто читает |
| --- | --- |
| `version` | загрузчик: вынимается раньше всего остального (`version::migrate`) |
| `log`, `reload`, `runtime` | ядро (`own`) |
| `ntp`, `certificate`, `network_namespaces`, `http_clients`, `cache`, `dns`, `adblock`, `subscriptions` | модуль секции (`Provide::Section`) |
| `admin` | Admin API (`app/ui`) |
| `inbounds`, `outbounds`, `endpoints`, `groups` | загрузчик: по сущности, блоки — модулям |
| `rule_sets` | загрузчик: имя и источник, тело — модулю (`Provide::RuleSet`) |
| `route` | загрузчик + модули: `route.rules` и `route.<ключ>` — модулям, остаток — ядру |

Новый ключ верхнего уровня модуль добавить не может: он отклоняется `root.finish` как
«unknown field». Открыты только подключи `route` (см. [секции](sections.md)). `experimental` из
sing-box читается до этой проверки и только ради старого имени `cache_file` ([миграция](../../usage/migration.md#версия-формата-и-переименования)).

## Что загрузчик знает сам

- **Форма сущности**: имя — ключ, тип — единственный ключ, не входящий в `ENTITY_BLOCKS`
  (`dial`, `reload`); `tls`, `transport`, `mux` (`PROTOCOL_BLOCKS`) пишутся внутри блока
  протокола, `split_entity` достаёт их оттуда; подробно в [сущностях](entities.md).
- **Пространство имён outbounds и групп** (`Names`): уникальность, зарезервированные символы
  шаблонов и `/`, ссылки с видом (`outbound: x`, `group: x`), шаблоны участников групп, циклы
  групп; см. [имена и ссылки](references.md).
- **`outbounds.defaults`**: слияние с каждым outbound'ом до декодирования; `tls`, `transport`,
  `mux` из `defaults` пишутся на его верхнем уровне и сливаются с одноимённым блоком внутри
  протокола выхода.
- **`route.final`** (`rules::route`): обязателен (`` route: `final` is required ``).
  - `{outbound: x}` / `{group: x}` — имя проверяется в `Names` и передаётся ядру как
    `route.final`;
  - `block` — загрузчик добавляет синтетический outbound `block` (имя `block`, `block-1`, …,
    свободное в `Names`) и делает его `final`: то, что набирает «outbound по умолчанию», тоже
    отказывается;
  - любое другое значение — последнее правило `{to: <значение>}` после написанных.
- **`route`**: запрещённые ключи с подсказкой — `rule_set` (rule-sets на верхнем уровне),
  `default_domain_resolver` (резолвер задаётся `dns.rules`), `geoip`/`geosite`.
- **Имена rule-sets**: множество имён до декодирования; источник — ровно один из `remote`,
  `file`, `inline`; имя — ключ, `tag` запрещён и дописывается загрузчиком.
- **Связка `dns` → `route`/`outbounds`**: блоки, которые DNS-модуль отдаёт через
  `Decoded::gives`, загрузчик раскладывает по адресатам ([dns](dns.md)).
- **Позиции объектов** (`Origin`) для дашборда.

## Что декодирует ядро

`ours_kernel::modules::own` добавляет в `Decoders` декодеры того, что принадлежит ядру, а не
модулю:

| Ключ | Тип | Особенность |
| --- | --- | --- |
| секция `log` | `LogOptions` | |
| секция `reload` | `ReloadOptions` | политика reload по умолчанию |
| секция `route` | `RouteOptions` | `final`, `default_domain_resolver` от DNS и прочее, что не правила; `default_http_client` здесь — ошибка «not built in (feature `router`)» |
| блок `reload` (`inbound`/`outbound`) | `ReloadPolicy` | `Decoded::hot()`: смена не пересобирает сущность |

`route` декодирует ядро потому, что `final` нужен графу компонентов при любом наборе модулей
(маршрутизатор по умолчанию — «первый outbound»). Если правила есть, а модуля `router` нет,
секция `route.rules` получает ошибку «not built in».

## Чего нет

- Слияния нескольких файлов, `include`, переменных окружения.
- Якорей, алиасов, merge keys и тегов YAML — их заменяет `outbounds.defaults`
  ([YAML](yaml-json.md)).
- Чтения sing-box JSON как конфигурации: `libs/json` — формат дерева и канонического вида,
  а `ours_codec::section`/`entities` — помощники тестов.
