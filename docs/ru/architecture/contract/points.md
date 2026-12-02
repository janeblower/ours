[English](../../../architecture/contract/points.md) | Русский

# Точки и расширения

`Provide::Point`, `Provide::Extension`, `Provide::Block`; `Extensions` — `crates/api/src/module.rs`.

Точка — место, куда другие модули добавляют варианты, а модуль-владелец задаёт их тип и
смысл. Так модули расширяют друг друга без того, чтобы владелец знал о вариантах.

```rust
Provide::Point("transport")                                     // открыть точку
Provide::Block { block: "transport", key: "ws", decode }        // вариант блока сущности
Provide::Extension { point: "conditions", key: "dns", value: &X }  // вариант-значение
```

Правила ([`Modules::new`](../kernel/modules.md)): у точки ровно один владелец (слот
`("points", name)`); расширять можно только открытую точку; расширять чужую — только при
владельце в `requires`; пара `(point, key)` уникальна в сборке.

## `Block` — варианты блоков сущностей

Блок сущности (inbound/outbound), декодируемый модулем-владельцем точки с тем же именем:

| Точка (владелец) | Варианты | Как пишется |
| --- | --- | --- |
| `transport` (`transport`) | `ws`, `http`, `httpupgrade`, `grpc`, `xhttp` — модули `transport-*` | `transport: { ws: {...} }` — ключ варианта |
| `mux` (`mux`) | `h2mux`, `smux`, `yamux`, `xray` (feature `cool`), `inbound` | у outbound — `mux: { smux: {...} }`; у inbound — `mux: {...}` без вариантов (ключ `inbound`) |
| `tls` (`tls`) | `inbound`, `outbound` | `tls: {...}` — без вариантов, ключ — сторона |
| `dial` (`dial`) | `outbound` | `dial: {...}` |

Блок с вариантами (`transport`, `mux` у outbound) декодируется по ключу варианта; блок без
вариантов (`tls`, `dial`, `mux` у inbound) — по стороне сущности (`Decoders::decode_side`). У
inbound блока `dial` нет. Решение принимает загрузчик —
[Блоки и варианты](../config/blocks.md).

Значение `Decoded` варианта — того типа, который ожидает владелец. Например, модуль
`transport` даёт хелпер `ours_transport_api::variant::decode(node, &KIND)`: варианты кладут в
блок `Configured` с замыканиями построения клиентской и серверной сторон, а протокол берёт его
через `variant::client(blocks, setup, caps)` (`crates/transport-api/src/variant.rs`),
не зная, какой транспорт собран.

Ключ `Block` — это и ключ в слоте, и вариант в сообщениях «transport `ws` is not built in».

## `Extension` — значения для владельца

`value: &'static (dyn Any + Sync)` — статическое значение типа, который определяет владелец.
Потребитель достаёт его с проверкой типа:

- в рантайме — `Extensions::get::<T>(point, key)`, `Extensions::keys(point)`; `Extensions`
  собирается из всех модулей сборки и публикуется сервисом (`Arc<Extensions>`), а также
  доступен из `Modules::extensions()`;
- при загрузке — `Scope::extension(point, key)` и `Decoders::extension(s)`.

`Provide::Condition(Entry)` — сокращение для `Extension { point: "conditions", key:
entry.key, value: &entry }` ([Правила и условия](routing.md)). Сейчас `Extension` в явном виде
использует `router` для условия `dns` в своей же точке `conditions`, `transport` — для `quic`,
`mux` — для `smux-server` (сервер smux trojan-go, `ours_api::mux::Sessions`) и `adblock` — для
`skip_adblock` в точке `dns_filter` модуля `dns`.

`Block` — тоже вариант своей точки: `Extensions::get::<BlockDecoder>(block, key)` даёт его декодер,
чтобы модуль строил вариант из своих опций (`v2ray-plugin` у `shadowsocks` декодирует блок
`transport.ws`, собранный из `plugin_opts`).

## Точки сборки

| Точка | Владелец | Расширяют |
| --- | --- | --- |
| `transport` | `transport` | сам `transport` (`quic`, feature `quic`), `transport-ws`, `transport-http`, `transport-httpupgrade`, `transport-grpc`, `transport-xhttp` |
| `tls` | `tls` | сам `tls` (`inbound`, `outbound`) |
| `mux` | `mux` | сам `mux` (и `smux-server`) |
| `dial` | `dial` | сам `dial` (`outbound`) |
| `dns_filter` | `dns` | `adblock` (`skip_adblock`) |
| `conditions` | `router` | `router` (`dns`), `rule-process` (`process_name`, `process_path`, `process_path_regex`, `package_name`, `package_name_regex`, `user`, `user_id`) |
