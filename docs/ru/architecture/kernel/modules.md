[English](../../../architecture/kernel/modules.md) | Русский

# Порядок модулей и `Modules::new`

`crates/kernel/src/modules.rs`. `Modules` — проверенный список модулей бинарника, через который
ядро получает всё остальное.

## Проверки `Modules::new(list)`

Список статический (`&'static [Module]`), поэтому любая ошибка — дефект бинарника, а не
конфигурации; её ловит тест `the_list_is_sound` в `app/ours/src/modules.rs`.

| Проверка | Ошибка |
| --- | --- |
| имя модуля уникально | `module `x` is listed twice` |
| каждый из `requires` есть в списке | `module `x` requires `y`, which is not built in` |
| слоты `Provide::slot` не повторяются (по паре `(point, key)`) | `modules `a` and `b` both provide `k` of `p`` |
| `Extension`/`Block` расширяет точку, которую кто-то открыл (`Provide::Point`) | `module `x` extends `p`, which no module opens` |
| модуль, расширяющий чужую точку, требует её владельца | `module `x` extends `p` of `y` without requiring it` |
| в `requires` нет цикла | `modules require each other in a cycle: a, b` |
| ровно один `Provide::Dispatcher` (два ловит проверка слотов) | `no module provides the dispatcher` |

Одинаковый ключ в разных точках — не конфликт: слот — пара `(point, key)`. Модуль может
расширять собственную точку без `requires` (так `router` добавляет условие `dns` в свою точку
`conditions`). Слоты: [Module](../contract/module.md).

## Порядок

`ordered()` — топологическая сортировка с сохранением исходного порядка: на каждом шаге берётся
первый по списку модуль, все `requires` которого уже упорядочены. Этот порядок определяет:

- порядок сборки юнитов (`Unit::build`) — юнит видит сервисы, опубликованные юнитами модулей,
  которые его модуль требует;
- порядок закрытия юнитов — обратный;
- поиск фабрик и декодеров — первый подходящий `Provide` (уникальность слотов делает его
  единственным).

## Что `Modules` выдаёт

- `decoders()` — `ours_api::config::Decoders` для загрузчика: декодеры блоков (`Block`, `Inbound`,
  `Outbound`), какие блоки берёт каждый тип (`Blocks`), расширения точек, секции, источники
  (`Source`), проверки (`Check`), части JSON Schema, источники rule-set; плюс собственное ядра —
  функция `own()`: секции `log`, `reload`, `runtime`, `route` (кроме того, что принадлежит модулям) и блок
  `reload` у inbound/outbound. Загрузчик описан в [Конфигурации](../config/README.md).
- `inbound(key)`, `outbound(key)` — фабрики; при отсутствии — ошибка с доступными ключами и
  пометкой «не собрано» (`with_known`, см. [Сборка бинарника](../build.md)).
- `rule_sets()`, `rules()`, `dns()` — `Option`: без модуля ядро берёт заглушки
  `no_rule_sets`, `no_rules` (`crates/kernel/src/adapter.rs`) и `no_dns` — они допускают только
  конфигурацию без rule-set'ов, правил и DNS.
- `dispatcher()` — фабрика диспетчера (наличие проверено в `new`).
- `units()` — по экземпляру каждого `Provide::Unit` (вызывается один раз на `Instance`).
- `section(key)` — ошибка для секции, которую не читает ни один модуль сборки.
- `extensions()` — `Arc<Extensions>`: все варианты точек сборки; ядро публикует его сервисом.
- `has(point, key)`, `key(point, key)`, `names()` — для бинарника и UI.

## `own()` и секция `route`

`route` декодирует ядро (`RouteOptions`, `crates/config/src/options/route.rs`), но правила и
rule-set'ы — модуль `router` (секции `route.rules`, `route.default_http_client`). Если в `route`
написан `default_http_client`, а `router` нет, `own()` отвечает «not built in (feature
`router`)».
