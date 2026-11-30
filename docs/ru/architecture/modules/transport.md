[English](../../../architecture/modules/transport.md) | Русский

# `transport`

Точка `transport`: слой под протоколом (VLESS, Trojan), который
превращает одно соединение в байтовый поток протокола, пряча кадры WebSocket, HTTP Upgrade,
HTTP-запросы или поток сообщений gRPC. Протокол пишет и читает байты и ничего о транспорте не знает.
Интерфейс, на котором встречаются протоколы и транспорты, — контракт
[`ours-transport-api`](../crates/transport-api.md); модулю остаются точка и транспорт поверх QUIC.
HTTP/2-слой HTTP-транспортов — `ours_proto::h2` (feature `h2` крейта
[`ours-proto`](../crates/README.md)).

| | |
|---|---|
| Крейт | `ours-mod-transport`, `modules/transports/transport` |
| Feature бинарника | нет, всегда в сборке |
| Features крейта | `quic` — транспорт поверх QUIC (`src/quic.rs`, `ours-quic`, `ours-transport-api/quic`), вариант `quic` точки; бинарник включает её с `transport-xhttp`; без неё транспорт поверх QUIC отклоняется |

## `requires`

`dial`, `tls`. Его требуют транспорты (`transport-*`, они расширяют точку) и протоколы, которые берут
транспорт из блоков (`trojan`, `vless`).

## `provides`

- `Provide::Point("transport")`. Варианты добавляют модули транспортов:
  `Provide::Block { block: "transport", key: "ws" | "http" | "grpc" | "httpupgrade" | "xhttp" }`
  и схемы `transport.<вид>`.
- `Provide::Extension { point: "transport", key: "quic" }`, значение
  `ours_transport_api::Quic<ListenOptions>`: `dial` даёт то, что набирает HTTP/3 для транспорта
  исходящего, `listen` — `QuicListener` входа, чей транспорт принимает QUIC; оба берут TLS для
  QUIC (`ours_quic::tls::Factory`) из сервисов. `vless` берёт его из `Extensions`. Без `quic`
  вариант есть и отказывает: «a transport over QUIC needs the transport feature `quic`» (модуль
  даёт одно и то же в любой сборке).

Ни протокол, ни транспорт не называют друг друга: протокол говорит, что ему нужно (`Caps`),
транспорт — что он даёт.

## Что остаётся в модуле (`src/lib.rs`, `src/quic.rs`)

- `MODULE` и схема блока `transport` (схемы вариантов `transport.<вид>`).
- `src/quic.rs` (feature `quic`) — вариант `quic`: набор HTTP/3 и слушатель поверх QUIC; без
  feature — отказывающий вариант в `src/lib.rs`.

## Зависимости

`ours-transport-api`, `ours-api`, `ours-config`, `ours-json`, `ours-tls-options`; с `quic` —
`ours-quic`, `ours-runtime`, `tokio`, `tracing`.

## Тесты

Юнит-тест в `src/lib.rs` (вариант `quic` находится по типу); интерфейс проверяется в
[`ours-transport-api`](../crates/transport-api.md), QUIC — `transport-xhttp` и interop-сценариями
`vless`.

Синтаксис: [транспорты](../../usage/transports/README.md).
