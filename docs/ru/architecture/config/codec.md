[English](../../../architecture/config/codec.md) | Русский

# Кодек

Код: `libs/codec` (крейт `ours-codec`), `libs/codec-derive` (`ours-codec-derive`).

Кодек переводит дерево `ours_json::Node` в типы опций и обратно. Типы опций — те же структуры,
что у sing-box (`InboundTLSOptions`, `DialerOptions`, `RuleSet` …): нативный YAML не имеет
своих типов опций, он приводится загрузчиком и модулями к узлу, который эти типы понимают.
Поэтому кодек повторяет поведение Go `encoding/json`, а нативная строгость включается
флагами контекста.

## Трейты

```rust
trait Decode { fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()>; ... }
trait Encode { fn encode(&self) -> Value; fn is_empty_value(&self) -> bool { false } }
trait References { fn references(&self, out: &mut Vec<Reference>) {} }
trait Fields { fn field_table() -> &'static FieldTable; ... }   // от derive
```

- `Decode` декодирует **в существующее значение**: как в Go, повторный ключ сливается с
  результатом предыдущего, `null` оставляет значение как есть. `decode_new` — от `Default`.
- `Encode` пишет то, что написал бы `json.Marshal`; `is_empty_value` — `omitempty`. Именно
  `Encode` даёт [канонический вид](canonical.md).
- `References` собирает имена других компонентов на любой глубине ([ссылки](references.md)).
- `Fields` — таблица JSON-полей структуры; ей пользуются `decode_struct`/`encode_struct`,
  проверки «поле принадлежит блоку `dial`» (`dialer_members`) и [JSON Schema](schema.md).

## Контекст `Cx`

| Поле | По умолчанию | Смысл |
| --- | --- | --- |
| `disallow_unknown` | `true` | неизвестное поле — ошибка `` unknown field `x` `` на ключе, с ближайшим именем и списком полей |
| `exact_names` | `false` | имя поля только точное; иначе Go-свёртка регистра (`fold_name`) |
| путь | пусто | ключи и индексы для текста ошибки (`with_key`, `with_index`) |

`Decoded::of` и собственные читатели модулей (например, `strict()` в синтаксисе router и DNS)
ставят `exact_names = true`: в нативном формате у
поля одно написание. `with_disallow` повторяет то, что в Go решается на каждый вызов
`Unmarshal`: вложенный ручной декодер может принимать неизвестные поля.

## Таблица полей

`FieldTable::build::<T>()` раскрывает вложенные (`flatten`) структуры, применяя правило Go:
выигрывает самое мелкое поле, два поля на одной глубине скрывают друг друга. `lookup`
ищет точное имя, затем свёрнутое; `lookup_in(key, cx)` учитывает `exact_names`. `names()` —
JSON-имена полей.

## Derive `#[derive(Options)]`

Генерирует `Fields`, `Decode`, `Encode`, `References` для структуры с именованными полями
(обобщённые не поддерживаются). Атрибуты `#[config(...)]`:

| Атрибут | Где | Смысл |
| --- | --- | --- |
| `no_decode`, `no_encode` | структура | писать `Decode`/`Encode` вручную; таблица полей всё равно генерируется |
| `rename = "name"` | поле | JSON-имя, если не совпадает с именем поля |
| `flatten` | поле | вложенная структура Go, её поля поднимаются |
| `skip` | поле | Go `json:"-"`; ссылки в нём всё равно собираются |
| `always` | поле | без `omitempty` |
| `reference = "kind"` | поле | имена компонентов: `inbound`, `outbound`, `dns_server`, `rule_set`, `network_namespace`, `http_client` |

## Типы значений

`ours_codec::types` — соответствия типов Go: `Listable<T>` (одно значение или список),
`Duration`, `Addr`, `Prefix`, `Prefixable`, `IpAddr`, `IpPrefix`, `IpAddrPort`, `Bytes`,
`MemoryBytes`, `NetworkBytes`, `ByteSlice` (base64), `RawJson`, `AnyValue`,
`TypedMap<K, V>`, `User`. Таблица соответствий — в doc-комментарии `types/mod.rs`.
`badoption`-адреса считают `null` ошибкой, `netip` — «не трогать».

## Типизированные объекты sing-box

`ours_codec::typed` повторяет двухпроходное чтение sing-box (`badjson.UnmarshallExcluded`):
базовые поля (`type`, `tag`) — обычным `Unmarshal`, остальное — через круг «в `any` и
обратно» (`goany::badjson`: числа становятся float64, дубликаты ключей схлопываются) и
строго. Нативный загрузчик тип и имя в объект не пишет; этими путями читаются файлы
rule-set'ов в исходном формате sing-box (`parse_rule_set` в
`modules/routing/router/src/options/rule_set.rs`, обычный Go-режим `Cx::new()`) и JSON в тестах
совместимости. `strconv` — разбор чисел из строк по правилам Go.

## Ошибки

`ours_codec::Error { path, offset, message }`. `offset` — байтовое смещение узла в исходном
тексте (из спана), по нему загрузчик ставит `строка:колонка`; `path` загрузчик отбрасывает.
Префикс `json: ` в сообщениях Go-совместимых ошибок срезается ([ошибки](errors.md)).

## Помощники для тестов

`ours_codec::section::<T>(json, key)` и `entities::<T>(json, key)` читают член документа
sing-box JSON — для тестов одного протокола без загрузчика.
