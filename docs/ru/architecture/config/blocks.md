[English](../../../architecture/config/blocks.md) | Русский

# Блоки и варианты

Код: `crates/native-config/src/entity.rs` (`taken`, `variant_block`, `policy`),
`crates/api/src/config.rs` (`Decoders::decode`, `decode_side`, `takes`),
`crates/kernel/src/modules.rs` (`Modules::new`, `Modules::decoders`).

Блок — часть сущности кроме протокола: `tls`, `dial`, `mux`, `transport`, `reload`. Блок
принадлежит не типу сущности, а модулю, который открывает одноимённую **точку**; тип только
объявляет, какие блоки он берёт.

## Три объявления

```rust
// модуль tls открывает точку и декодирует обе стороны
Provide::Point("tls"),
Provide::Block { block: "tls", key: "inbound",  decode: block::decode_inbound },
Provide::Block { block: "tls", key: "outbound", decode: block::decode_outbound },

// модуль ws добавляет вариант в чужую точку
Provide::Block { block: "transport", key: "ws", decode: ... },

// тип vless говорит, какие блоки берёт
Provide::Blocks { section: "outbounds", key: "vless", blocks: &["tls", "transport", "mux", "dial"] },
```

`Modules::new` проверяет: точку `block` кто-то открывает (`Provide::Point`), и модуль,
добавляющий вариант, требует открывающего (`requires`). Пара `(block, key)` уникальна в
сборке (`Provide::slot`). `Modules::decoders` складывает все `Provide::Block`,
`Provide::Inbound` и `Provide::Outbound` в одну таблицу `(block, key, BlockDecoder)`: блок
протокола — это запись с `block = "inbounds"`/`"outbounds"`.

## Блок без вариантов и блок с вариантами

- **Сторона** (`decode_side(block, side, ...)`): ключ записи — `inbound` или `outbound`.
  Так декодируются `tls`, `dial` (только `outbound`), `mux` у inbound и `reload`.
  Пустой блок (`tls:` без значения) декодируется как пустая карта.
- **Вариант** (`variant_block`): блок — карта из одного ключа, ключ выбирает вариант:
  `transport: {ws: {...}}`, `mux: {smux: {...}}`. Поле `type` внутри варианта запрещено
  (`` the kind is the key, no `type` ``). Канонический вид оборачивается в
  `{<вариант>: ...}`, чтобы смена варианта меняла отпечаток.

Кто открывает и кто наполняет точки:

| Точка | Открывает | Варианты / стороны |
| --- | --- | --- |
| `tls` | `tls` | `inbound`, `outbound` |
| `dial` | `dial` | `outbound` |
| `mux` | `mux` | `inbound`; `h2mux`, `smux`, `yamux` |
| `transport` | `transport` | `ws`, `grpc`, `http`, `httpupgrade`, `xhttp` — модули `transport-*` |
| `reload` | ядро (`own`, не точка) | `inbound`, `outbound` |

`reload` — не точка: ядро регистрирует его через `Decoders::and_block`, минуя `Modules::new`,
и загрузчик принимает его у любого типа, не спрашивая `takes`.

## Проверки до декодирования

`taken(cx, section, name, kind, block, variants)`:

1. `Decoders::takes(section, kind, block)`; тип, не объявивший `Provide::Blocks`, не берёт
   ничего; тип, которого сборка не знает, пропускается (он упадёт как неизвестный сам);
2. вариант или сторона ищется в таблице; нет — `` unknown transport `quic`; available: ... ``
   или `` ... is not built in (feature `transport-ws`) ``.

Отсутствие блока в сборке и отказ типа — разные ошибки: первая про сборку, вторая про
конфигурацию.

## Что модуль блока получает и отдаёт

Декодер блока — `fn(&Node) -> Result<Decoded>`; `Scope` ему не нужен: имена блок не
проверяет. Исключение — `dial.detour`: загрузчик сам проверяет его в `Names` до вызова
модуля (кроме серверов подписок: их `detour` вписывает модуль подписок из `via` и связей
между серверами и сам выбрасывает серверы, чья цель пропала, — `drop_dependents`).

Значение блока потом достаёт фабрика сущности: `blocks.get::<T>("tls")`, а блок протокола —
`blocks.protocol::<T>()`. Тип `T` известен только модулю-владельцу; варианты чужих модулей
модуль точки получает через `Extensions`/`Scope::extension` (см.
[контракт](../contract/README.md)).

## Блок, данный секцией

Сущность может получить блок не из своего текста: DNS-модуль отдаёт outbound'ам
`domain_resolver` через `Decoded::gives`, загрузчик вставляет его `Context::add_block`
([dns](dns.md)). Для фабрики такой блок не отличается от написанного.

## Добавить блок

Чтобы у сущностей появился новый блок, нужно: модуль с `Provide::Point` и
`Provide::Block`; имя блока в `ENTITY_BLOCKS` (блок сущности) или `PROTOCOL_BLOCKS` (блок,
который берут не все протоколы, — пишется внутри блока протокола) и ветка в `inbound`/`outbound` загрузчика (список
блоков закрыт там же, где верхний уровень); `Provide::Blocks` у типов, которые его берут;
часть схемы. Новый вариант существующей точки требует только модуля.
