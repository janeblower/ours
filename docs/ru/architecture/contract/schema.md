[English](../../../architecture/contract/schema.md) | Русский

# JSON Schema

`Provide::Schema` — `crates/api/src/module.rs`; хелперы — `crates/config/src/schema.rs`. Схему
целиком собирает загрузчик (`ours_native_config::json_schema`, команда `ours schema`) —
см. [JSON Schema в конфигурации](../config/schema.md).

```rust
Provide::Schema { name: &'static str, schema: SchemaPart }
type SchemaPart = fn(decoders: &Decoders) -> Value;
```

Каждый модуль описывает свою часть; загрузчик кладёт части в `$defs` под их именами, и часть
может сослаться на другую: `ours_config::schema::reference(name)` → `{"$ref": "#/$defs/<name>"}`.
`SchemaPart` получает `Decoders` сборки, чтобы описать только собранные варианты (например,
условия правил).

Имена частей:

- секция верхнего уровня — по её ключу: `dns`, `ntp`, `cache`, `route`, `rule_sets`,
  `groups`;
- протокольный блок — `inbounds.<тип>`, `outbounds.<тип>`.

Значения листовых членов схема не описывает: их проверяет декодирование. Схема перечисляет
члены блоков, чтобы редактор подсказывал имена и ловил лишние.

## Хелперы `ours_config::schema`

| Функция | Что даёт |
| --- | --- |
| `inbound::<T>()` | протокольный блок inbound по таблице полей `T`: без `listen_port` и общих блоков; `bind_interface` → `interface`, `routing_mark` → `fwmark` (`listener`) |
| `outbound::<T>()` | протокольный блок outbound: без `server_port`, `tls`/`transport`/`multiplex` и членов `DialerOptions`; `udp_over_tcp` — вложенный блок |
| `fields_of::<T>(without)`, `table_names(table, without)` | имена полей из `FieldTable` (`ours_codec::Fields`) |
| `without(part, names)`, `replaced(part, remove, key, value)` | `part` без членов `names`; `part`, в котором члены `remove` заменены на `key: value` |
| `renamed(names, renames)` | переименовать, отсортировать, убрать дубли |
| `block(names)`, `with(names, blocks)` | объект из листовых членов (любые значения) и вложенных блоков |
| `object(properties)` | объект ровно с этими членами (`additionalProperties: false`), допускает `null` (`key:` без значения) |
| `map_of(value)`, `list_of(value)`, `one_of(choices)` | словарь, массив, `anyOf` |
| `string()`, `strings(values)`, `any()`, `schema(members)` | строка, перечисление, что угодно, произвольный объект схемы |
| `condition(fields, added)` | `match`: поля правила + `geoip`/`geosite` + добавленные модулями условия + `any`/`all`/`not` |
| `rule(conditions, actions, targets)` | правило: `match`, `do`, `to` |
| `conditions(decoders, place)` | схемы условий из точки `conditions`, допустимых в `Place::Route`/`Place::Dns` |

Пример (`modules/protocols/anytls/src/lib.rs`):

```rust
ours_api::Provide::Schema {
    name: "inbounds.anytls",
    schema: |_| ours_config::schema::inbound::<options::AnyTLSInboundOptions>(),
},
```
