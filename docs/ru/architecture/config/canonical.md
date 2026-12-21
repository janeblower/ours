[English](../../../architecture/config/canonical.md) | Русский

# Канонический вид и reload

Код: `crates/api/src/config.rs` (`Decoded`, `Blocks::cold`, `Part`), `crates/kernel/src/graph.rs`,
`crates/kernel/src/plan.rs`, `crates/config/src/defaults.rs`.

Reload сравнивает не тексты и не YAML-деревья, а то, что модули декодировали. Для этого у
каждого `Decoded` есть канонический вид.

## `canonical`

`Decoded::new(value)` вычисляет `canonical = value.encode()` — значение, записанное обратно
кодеком так, как его записал бы Go `json.Marshal` (`omitempty`, порядок полей структуры).
Позиций в нём нет. Следствия:

- `server: a.com:443` и `server: a.com` + порт, `[a]` и `a`, разный порядок ключей в тексте,
  комментарии — дают один вид;
- поля, оставленные пустыми, в виде отсутствуют; умолчания (`ours_config::defaults`) применяются
  модулями при сборке, а не при декодировании — смена константы умолчания в коде не меняет вид;
- блок-вариант оборачивается в `{<вариант>: ...}` (`variant_block`), чтобы `ws` → `grpc`
  с одинаковыми полями различались;
- условия модулей в правилах пишутся «как написаны» (`Written::encode`) и поднимаются к прочим
  условиям (`flat`).

`Blocks::canonical()` — объект `{блок: вид}`; `Blocks: PartialEq` и `Config: PartialEq`
сравнивают виды.

## `cold` и `hot`

`Decoded::cold` — та часть вида, изменение которой требует пересоздать компонент:

- `None` — весь вид холодный;
- `Some(Value::Null)` — всё применяется на месте (`Decoded::hot()`); такой блок
  `Blocks::cold()` пропускает целиком. Так устроен блок `reload` (`ReloadPolicy`): смена
  политики ничего не пересобирает;
- иное значение — модуль выделил горячую часть сам.

## Компоненты и отпечаток

Граф ядра (`Graph::build`) делает из `Config` компоненты:

| Откуда | Компонент | Опции для отпечатка |
| --- | --- | --- |
| inbound / outbound | `Inbound`/`Outbound` по имени | `{type, tag, blocks: Blocks::cold()}` |
| endpoint | `Outbound` и `Inbound` по имени | то же, что у inbound / outbound |
| rule-set без частей | `RuleSet` | то же |
| `Decoded::parts` секций и rule-sets | вид по `Part::kind` | `{part: Part::cold, "<секция>.<ключ>": ...}` для `Part::reads` |
| секция `log` | `Log` | `canonical` |
| секция `route` (ядро) | `Route` | `RouteOptions` |

`fingerprint` — хеш `ours_json::to_string_pretty(options)`. План reload (`plan.rs`) сравнивает
отпечатки одинаковых `ComponentId`: равный — компонент сохраняется, иной — пересобирается,
нового нет — создаётся, пропавший — закрывается. Несколько частей с одним id (например, две
секции об одном компоненте) сливаются в один массив опций.

Секция, которая не описала `parts`, компонентов не даёт: её изменение видит только тот, кто
её читает (юнит модуля через `Build::section`, `Build::plan`). `reload` и `route` частей не дают;
`route` граф добавляет сам как компонент `Route`.

## Зависимости

Рёбра графа — из `references` и `defaults` (см. [имена и ссылки](references.md)): компонент,
чья транзитивная зависимость добавлена или изменена или чей набор зависимостей сменился,
получает в плане `Change::DependencyChanged(причины)`. Что с ним делать, решает ядро; модуль
только честно перечисляет ссылки (`References`,
`#[config(reference = ...)]`). Ссылка, которую модуль не перечислил, не попадёт в граф, и
зависимый компонент не узнает о пересборке.

## Сокеты inbound'а

Отдельно от отпечатка ядро решает, может ли новый inbound забрать сокеты старого
(`replaced_by` в `instance.rs`). Канонический вид для этого не читается: сравнивается то, что
сообщают сами inbound'ы, — `Inbound::socket_identity` и `Inbound::udp_listener_fragmentation`.
Слушающий inbound строит идентичность из `ListenOptions::socket_identity` (`listen`,
`listen_port` и `interface`, `fwmark`, `reuse_addr`, `netns` блока `listener`).

## `ours_config::defaults`

Константы значений для неустановленных полей расширений этой реализации:
`FAKEIP_FLUSH_INTERVAL_SECS`, параметры проб групп (`GROUP_TEST_URL`, `GROUP_*`,
`FALLBACK_RECOVERY_SUCCESSES`), параметры `xhttp`/`xmux`. Они лежат в `ours-config`, рядом с
опциями, а не в модулях, которые их применяют: так значение одно для всех потребителей
(например, `GROUP_IDLE_TIMEOUT_SECS` использует и `group`, и модуль подписок). В
канонический вид и отпечаток не входят.

Подробно о плане, графе и передаче соединений — [ядро](../kernel/README.md).
