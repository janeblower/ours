[English](../../../architecture/config/contract-types.md) | Русский

# Типы `ours_api::config`

Код: `crates/api/src/config.rs`. Это контракт между загрузчиком, модулями и ядром: модуль
возвращает `Decoded`, загрузчик собирает `Config`, ядро и фабрики читают `Blocks`.

## `Decoded`

Блок или секция, как их декодировал модуль.

| Поле | Смысл |
| --- | --- |
| `value: Arc<dyn Any + Send + Sync>` | значение модуля; тип знает только он |
| `canonical: Value` | то же, закодированное обратно (`Encode`), без позиций: равные опции дают равный вид, как бы ни были записаны |
| `references: Vec<Reference>` | имена других компонентов (`References`); из них граф строит рёбра |
| `cold: Option<Value>` | `canonical` без того, что reload применяет на месте; `None` — всё холодное, `Some(Null)` — всё горячее (`hot()`) |
| `written: Vec<Span>` | для секции-списка: где записан каждый элемент (позиции правил) |
| `gives: Vec<Given>` | блоки, которые секция отдаёт другим |
| `parts: Vec<Part>` | компоненты, на которые делится секция; у блока сущности пусто |
| `defaults: Vec<Reference>` | компоненты, которые секция делает умолчанием своего вида |

Конструкторы: `Decoded::of::<T>(node)` — декодировать узел в `T` с точными именами полей;
`Decoded::new(value)` — из готового значения (вычисляет `canonical` и `references`);
`hot()`, `whole(kind)` (секция — один компонент), `each::<T>(kind, name)` (секция-список,
по компоненту на элемент).

## `Given`

`{ section, name, block, decoded }` — блок `block`, который секция отдаёт сущности `name`
раздела `section`; пустой `name` — другой секции. Используется только DNS — см.
[dns](dns.md#резолверы-outboundов-gives).

## `Part`

Компонент для reload: `kind` (`ComponentKind`: `DnsServer`, `HttpClient`, `RuleSet`, …), `name`
(пусто — единственный своего вида), `cold` (что пересобирает компонент), `references`,
`defaults: Vec<RefKind>` (виды, умолчание которых он использует, не называя), `reads:
Vec<(секция, ключ)>` (чужие поля, входящие в его отпечаток). `Part::of(kind, name, &value)`.
Вид без собственного варианта — `ComponentKind::Other(name)`.

## `Blocks`

Декодированные блоки одной сущности (или секции `Config::sections`) по имени, в порядке
декодирования; `kind` — имя блока протокола.

- `of(kind, protocol)`, `set_protocol`, `insert` (заменяет одноимённый);
- `protocol::<T>()`, `get::<T>(name)` — значение по типу;
- `canonical_of(name)`, `sets(name)` (блок есть и непуст), `canonical()`, `cold()`;
- `references()` — ссылки всех блоков;
- `PartialEq` и `Debug` — по `canonical()`.

## `Config`

```rust
pub struct Config {
    pub sections: Blocks,                       // секции по ключу
    pub inbounds: Vec<(String, Blocks)>,
    pub outbounds: Vec<(String, Blocks)>,
    pub endpoints: Vec<(String, Blocks)>,
    pub rule_sets: Vec<(String, Blocks)>,
}
```

`Clone`, `PartialEq` (сравнение канонических видов), `Default`. Больше ядро ничего о
конфигурации не получает: ни текста, ни YAML-дерева.

## `Decoders`

Декодеры сборки и знания о том, чего в сборке нет. Строится `Modules::decoders()` +
`modules::own`; поля заполняются `with_*`/`and_*`.

| Поле | Источник | Методы |
| --- | --- | --- |
| `entries` | `Provide::Block`, `Inbound`, `Outbound`, `Endpoint`, `own` | `decode`, `decode_side`, `decode_protocol` |
| `takes` | `Provide::Blocks` | `takes` |
| `known` | `build.rs` (`Known`) | `left_out`, `knows_section`, тексты ошибок |
| `extensions` | `Provide::Extension`, `Provide::Condition`, `Provide::Block` (его декодер) | `extension`, `extensions` |
| `sections` | `Provide::Section` (с видом секции), `own` | `has_section`, `decode_section` |
| `rule_sets` | `Provide::RuleSet` | `decode_rule_set` |
| `sources` | `Provide::Source` | `has_source`, `expand` |
| `held` | `with_held` | подменяет состояние источника (тесты, черновик) |
| `checks` | `Provide::Check` | `check` |
| `schemas` | `Provide::Schema` | `schemas` |

## `Scope`

Что видит декодер секции, правила, rule-set'а или источника о прочей конфигурации. Реализация
загрузчика — `Context` (`crates/native-config/src/rules.rs`); для чтения вне конфигурации
(правила rule-set'а, тесты) — `ours_route_api::rules::Detached(&[модули])`, знающий только расширения.

| Метод | Назначение |
| --- | --- |
| `kind(name)` | `outbound`/`group` для известного имени |
| `of_kind(node, kind)` | ссылка с видом: `outbound: x`, `group: x` |
| `any(node, what)` | ссылка на outbound или группу (не на сервер подписки) |
| `select(pattern, span)` | имена по шаблону + предупреждение «сейчас пусто» |
| `has_rule_set(name)` | rule-set с таким именем есть |
| `warn(text)` | предупреждение загрузки |
| `extension(point, key)`, `left_out(point, key)` | вариант чужого модуля / модуль, которого нет в сборке |
| `namespace(name)` | объявить пространство имён подписки |
| `unique(section, base)` | свободное имя `base`/`base-<n>`, занимается сразу |
| `accepts(&Entity)` | загрузится ли сущность (пробное понижение) |

## `Entity`, `Expanded`, `Expand`

Источник (`Provide::Source { section, expand }`) отдаёт `Expanded { entities }`; `Entity` —
`{ section, name, node, namespace }`, где `section` — `inbounds`, `outbounds`, `groups` или
`route.rules`, `node` — сущность в нативной форме, `namespace` — пространство имён подписки.
`Expand = fn(&Node, &dyn Scope, held: Option<&dyn Any>) -> Result<Expanded>`.

## `View`, `Seen`, `Located`, `Check`

`Check = fn(&dyn View) -> Result<(), Located>` выполняется после декодирования всех
сущностей. `View::entities()` — inbounds и outbounds как `Seen { section, name, blocks,
supplied }` (`supplied` — секция, чей источник дал сущность, например `dns`);
`View::written(section, name, path)` — спаны ключа и значения в написанном (слитом с
`defaults`) узле. `Located { message, span, first }`. Пример — `modules/protocols/tproxy/src/config.rs`
(`auto_nft` только у одного inbound'а, требования к `dns.listen`).

## Помощники узлов (`ours_config`)

Они лежат в `crates/config` (`ours_config`), а не в `ours_api::config`: `members`, `take`, `finish` (ошибка на первом лишнем ключе со списком допустимых), `string`,
`strings`, `list`, `single`, `tagged`, `address`, `split_address`, `rename`, `enable`,
`refuse`, `listener_members`/`dialer_members`, `listener`/`dialer`, `fuse_options`, `same`,
`error`, `kind_of`. Все ошибки — `ours_codec::Error` со смещением.
