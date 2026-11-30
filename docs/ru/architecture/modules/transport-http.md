[English](../../../architecture/modules/transport-http.md) | Русский

# `transport-http`

HTTP-транспорт V2Ray: камуфляж HTTP/1.1, туннели HTTP/1.1 и мультиплексированные тела HTTP/2.
Только регистрация: его HTTP/2-слой (соединение, flow control, keepalive, gRPC-lite кадрирование)
лежит в `ours-proto` под feature `h2` (`crates/proto/src/h2/`) и общий с
[`transport-grpc`](transport-grpc.md) и [`transport-xhttp`](transport-xhttp.md).

| | |
|---|---|
| Крейт | `ours-mod-transport-http`, `modules/transports/http` |
| Feature бинарника | `transport-http` |
| Features крейта | нет |

## `requires`

`transport` — расширяет его точку.

## `provides`

- `Provide::Block { block: "transport", key: "http" }`.
- `Provide::Schema { name: "transport.http" }` — поля `V2RayHTTPOptions`.

Синтаксис: [HTTP](../../usage/transports/http.md).

## Зависимости

`ours-transport-api`, `ours-proto` (feature `h2`), `ours-config`, `ours-api`.

## Устройство

- `src/lib.rs` — `KIND` и `MODULE`; остальное — в `ours-proto`, `src/h2/mod.rs`: `Config` (блок), `Options` (проверенные параметры; `Options::grpc` — форма
  запроса gRPC-lite на том же HTTP/2-слое), `Client` (переиспользуемые HTTP/2-сессии, как
  их раскладывает `SessionMode`, либо прозрачный HTTP/1.1. Сессию ведёт одна задача, и её
  потоки с её TLS упираются в одно ядро на обоих концах. `PerShard`, по умолчанию, держит по
  сессии на шард (ключ — поток ОС шарда), и потоки шарда не переходят между потоками ОС;
  `Shared` — одну на outbound; `PerStream` не делит занятую сессию, а сессия сверх первой
  держится только своими потоками и закрывается GOAWAY с последним. `SessionMode::resolve`
  переводит устаревшие `session_per_shard`/`share_session`), `Server` (HTTP/1.1 и HTTP/2 prior knowledge),
  `H2Io` (соединение сервера, как его читает HTTP/2).
- `src/h2/tunnel.rs` (`ours-proto`) — поток HTTP/2 как дуплексный байтовый поток (сырой или сообщениями
  gRPC-lite); записи передаются соединению пуловыми буферами как есть, чтение отдаёт то, что
  соединение получило; `Tunnel` реализует `Splice`.
- `src/h2/grpc.rs` (`ours-proto`) — кадрирование gRPC-lite: каждое сообщение — поле 1 protobuf типа bytes.
- `src/h2/keepalive.rs` (`ours-proto`) — HTTP/2 ping при простое чтения; соединение продолжает опрашиваться, пока
  ждёт pong.

## Тесты

`modules/transports/http/tests/transport.rs`; юнит-тесты в `crates/proto/src/h2/grpc.rs`.
