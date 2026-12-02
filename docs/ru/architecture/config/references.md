[English](../../../architecture/config/references.md) | Русский

# Имена и ссылки

Код: `crates/native-config/src/tree.rs` (`Names`, `glob_match`), `crates/native-config/src/entity.rs`
(`names`, `group_members`, `find_cycle`), `libs/codec/src/refs.rs`, `crates/kernel/src/graph.rs`.

Ссылки проверяются в два слоя: **загрузчик** — по написанным именам и в момент загрузки
(ошибка с позицией), **граф ядра** — по `References` декодированных значений (рёбра
зависимостей для reload).

## Пространства имён

| Пространство | Где | Проверка |
| --- | --- | --- |
| outbounds + группы + endpoints | `Names` | общее: outbound и группа не могут называться одинаково |
| серверы подписок | `Names` (`servers`) | `<подписка>/<сервер>`, уникальны заранее |
| inbounds | `Context::inbound_names` | для `Scope::unique` |
| rule-sets | `Context::rule_sets` | `Scope::has_rule_set` |
| upstreams DNS | модуль `dns` | внутри секции |

`check_name`: пустое имя, символы шаблонов `* ? [ ] { }` и `/` в написанных именах запрещены.
`/` зарезервирован за серверами подписок. В именах inbounds, rule-sets и upstreams символы шаблонов
допустимы, а `/` — нет (проверяет `check_name`). Повтор — `` `x` is already the name of an outbound (first at
строка:колонка) ``.

Все имена outbounds и групп заносятся в `Names` до декодирования чего-либо — ссылки вперёд и
взаимные ссылки работают без порядка в тексте.

## Виды ссылок в тексте

- `Names::of_kind(node, Kind)` — ссылка с видом: `{outbound: x}` или `{group: x}` в
  `route.final`, `to`. Не тот вид — `` `x` is a group: use `group: x` ``.
- `Names::any(node, what)` — outbound или группа: `dial.detour`, `members`, `via`.
- Сервер подписки по имени из этих мест недоступен (`reach it through a group`): серверы
  приходят и уходят, держаться за них может только группа.
- Ссылка на rule-set — `rule_set: имя` в `match`; `geoip: x`/`geosite: x` — это rule-set
  `geoip-x`/`geosite-x`.

Модули проверяют ссылки через `Scope` (`of_kind`, `any`, `select`, `has_rule_set`), не видя
`Names` напрямую.

## Шаблоны

`Names::select(pattern, span)`: строка без символов шаблона — само имя (должно существовать);
иначе `{a,b}` раскрывается (без вложенности), каждая альтернатива — glob (`*`, `?`, `[...]`
с `!`/`^` и диапазонами), совпадения — в порядке определения (`Names::order`: outbounds,
группы, серверы подписок). Пустой результат — ошибка `matches no outbound or group`.

`select_soft` — то же для мест, которые могут касаться подписок: шаблон с `/` или имя из
пространства подписки, не выбравшие ничего, дают пустой список и предупреждение (`matches
no server now`, `is not a server now`) вместо ошибки.

## Участники групп

`group_members` для каждой группы:

1. `members` — список имён и элементов `{match: шаблон}` или один `{match: ...}`;
2. имя → `any` (или `select_soft`, если оно в пространстве подписки); шаблон →
   `select_soft`, сама группа из результата исключается;
3. дубликаты отбрасываются с сохранением порядка;
4. группа, касающаяся подписок, помечается «открытой» (`open_groups`): может быть пустой,
   получает `allow_empty`, пустая — предупреждение `is empty: it refuses new connections`;
5. `find_cycle` — DFS по уже разрешённым именам; цикл — ошибка на первой группе цикла:
   `` group `a` contains itself: a -> b -> a ``.

Разрешение шаблонов — дело загрузчика, а не модуля групп: модуль получает готовый список
`members`, а шаблон пересчитывается при каждой загрузке (в том числе при смене серверов
подписки).

## `RefKind` и `References`

После декодирования ссылки живут в значениях. Поле с `#[config(reference = "outbound")]`
(derive) или ручная реализация `References` складывает `Reference { kind, tag }` в
`Decoded::references`/`Part::references`.

```rust
enum RefKind { Inbound, Outbound, DnsServer, RuleSet, NetworkNamespace, HttpClient }
```

Граф ядра (`Graph::build`) превращает ссылки в зависимости компонентов: ссылка на
отсутствующий или на самого себя — `unresolved`. Кроме явных ссылок:

- `Part::defaults: Vec<RefKind>` — компонент использует умолчание вида (rule-set без
  `http_client` и `via` зависит от HTTP-клиента по умолчанию);
- `Decoded::defaults: Vec<Reference>` — секция назначает умолчание вида
  (`route.default_http_client`); для outbounds умолчание — `route.final`; без назначения —
  первый компонент вида.

Подробно о графе и плане reload — [ядро](../kernel/README.md).

## Исчезнувшие группы подписки

Ссылка `group: <подписка>/<группа>` на группу, которую подписка сейчас не описывает, не
ошибка: `of_kind` запоминает её в `Names::gone`, а загрузчик создаёт заместителя — см.
[подписки](subscriptions.md).
