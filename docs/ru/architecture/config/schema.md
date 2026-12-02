[English](../../../architecture/config/schema.md) | Русский

# JSON Schema

Код: `crates/native-config/src/schema.rs` (`json_schema`), `crates/config/src/schema.rs`,
`crates/api/src/config.rs` (`SchemaPart`, `Decoders::schemas`), `app/ours/src/main.rs`.

Схема нужна редакторам (yaml-language-server): подсказки ключей и подсветка лишних. Она
описывает **форму** — какие ключи где допустимы; значения листовых полей не описываются
(`any()`), их проверяет декодирование.

## Команда

```
ours schema [output.json]
```

`json_schema(&modules::get().decoders())` — схема **этой сборки**: типы, секции и условия
модулей, не собранных в бинарник, в неё не попадают (кроме мест, которые загрузчик описывает
сам, см. ниже).

## Части

Модуль описывает то, что декодирует:

```rust
Provide::Schema { name: "outbounds.vless", schema: |_| ours_config::schema::outbound::<VLESSOutboundOptions>() }
Provide::Schema { name: "dns", schema: schema::dns }
// SchemaPart = fn(decoders: &Decoders) -> Value
```

Правило имён: часть с именем ключа верхнего уровня (`dns`, `route`, `groups`, `ntp`,
`cache`, `rule_sets`) — схема этой секции; `inbounds.<тип>`/`outbounds.<тип>` — блок
протокола типа; `transport.<вид>` — блок `transport` этого вида (описывает модуль транспорта).
`SchemaPart` получает `Decoders`, чтобы описать то, что добавляют другие
модули: маршрутизатор вставляет в `match` условия из точки `conditions`
(`ours_config::schema::conditions(decoders, place)` — по `Entry::schema` каждого условия для
`Place::Route`/`Place::Dns`).

## Сборка `json_schema`

1. Загрузчик кладёт свои части: `version`, `dial`, `listener`, `log`, `reload`, `runtime`,
   `route` (без модуля правил — только то, что читает ядро), `inbounds`, `outbounds`,
   `endpoints`, `groups`, `subscriptions`, и заглушки, которые заменяют модули: `tls`,
   `certificate`, `network_namespaces`, `http_clients`, `transport`, `mux.inbound`, `mux.outbound`.
   Только `dial` и `listener` описываются по типам опций `ours-config`, а не по модулям сборки.
2. Части модулей заменяют одноимённые части загрузчика и добавляются.
3. `inbounds`/`outbounds` — `map_of(object)` с блоками протоколов по `$ref` на
   `inbounds.<тип>`/`outbounds.<тип>`, плюс `tls`, `transport`, `mux`, `dial` (outbound),
   `reload`; `subscriptions.patch` — схема outbound'а. `transport` — виды из частей
   `transport.<вид>` модулей сборки, поэтому `quic` и транспорты, не собранные в бинарник, в
   схеме не появляются.
4. Корень — `object` с ключами `version` и `TOP_LEVEL`, у которых есть часть, по `$ref`; все части —
   в `$defs`; `$schema` — draft 2020-12.

## Строительные блоки `ours_config::schema`

| Функция | Что даёт |
| --- | --- |
| `object(props)` | карта с этими ключами и только ими (`additionalProperties: false`), `null` допустим (`key:` без значения) |
| `block(names)`, `with(names, blocks)` | листовые поля `any()` + вложенные блоки |
| `fields_of::<T>(without)`, `table_names` | имена полей из таблицы `Fields` типа опций |
| `renamed(names, renames)` | нативные имена (`bind_interface` → `interface`, `server_name` → `sni`) |
| `inbound::<T>()`, `outbound::<T>()`, `listener(table)` | блок протокола, как его видит `listener`/`dialer`: без `listen_port`/`server_port`, полей `dial`, общих блоков; `udp_over_tcp` — блок |
| `map_of`, `list_of`, `one_of`, `string`, `strings`, `any`, `reference` | общие конструкции |
| `condition`, `rule`, `conditions` | `match` (поля правила + условия модулей + `any`/`all`/`not`), правило `match`/`do`/`to` |

Имена полей берутся из тех же таблиц полей, по которым декодирует кодек, поэтому новое поле
типа опций появляется в схеме без правки схемы. Переименования и исключения повторяют то, что
делают `listener`/`dialer` и загрузчик, — их приходится держать согласованными вручную.

## Тесты

`crates/native-config/tests/json_schema.rs`, `crates/native-config/tests/schema.rs`.
