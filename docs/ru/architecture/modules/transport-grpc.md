[English](../../../architecture/modules/transport-grpc.md) | Русский

# `transport-grpc`

gRPC-lite: потоки HTTP/2, несущие protobuf-сообщения с байтами, без сервисной машинерии gRPC.
Тонкая обёртка над HTTP/2-клиентом и сервером `ours_proto::h2` (feature `h2` крейта `ours-proto`) в форме
запроса gRPC.

| | |
|---|---|
| Крейт | `ours-mod-transport-grpc`, `modules/transports/grpc` |
| Feature бинарника | `transport-grpc` |
| Features крейта | нет |

## `requires`

- `transport` — расширяет его точку.
- Крейт вызывает `ours_proto::h2` (не модуль): `Client(ours_proto::h2::Client, Duration)` и
  `Server(ours_proto::h2::Server)`; кадрирование сообщений — там же (`h2/grpc.rs`).

## `provides`

- `Provide::Block { block: "transport", key: "grpc" }`.
- `Provide::Schema { name: "transport.grpc" }` — поля `V2RayGRPCOptions`.

Синтаксис: [gRPC](../../usage/transports/grpc.md).

## Зависимости

`ours-transport-api`, `ours-proto` (feature `h2`), `ours-api`, `ours-codec`, `tokio`.

## Устройство

Весь модуль — `src/lib.rs`: `Config` (блок `transport.grpc`), `client`/`server`, `KIND`.
Предел длины сообщения — `ours_transport_api::GRPC_MAX_MESSAGE_LEN`.

## Тесты

`modules/transports/grpc/tests/transport.rs` (использует `ours-relay` как dev-зависимость).
