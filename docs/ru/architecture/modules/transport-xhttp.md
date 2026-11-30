[English](../../../architecture/modules/transport-xhttp.md) | Русский

# `transport-xhttp`

Split HTTP транспорт Xray (XHTTP) поверх HTTP/1.1 и HTTP/2: чтение и запись соединения идут
разными HTTP-запросами. Блок `transport.xhttp` — расширение схемы sing-box.

| | |
|---|---|
| Крейт | `ours-mod-transport-xhttp`, `modules/transports/xhttp` |
| Feature бинарника | `transport-xhttp` |
| Features крейта | нет |

## `requires`

- `transport` — расширяет его точку.
- Крейт вызывает `ours_proto::h2` (HTTP/2-слой, не модуль). Его плечи HTTP/3 набираются через
  `Connector` исходящего, который `vless` обслуживает вариантом `quic` точки; бинарник включает
  `ours-mod-transport/quic` вместе с `transport-xhttp`.

## `provides`

- `Provide::Block { block: "transport", key: "xhttp" }`.
- `Provide::Schema { name: "transport.xhttp" }` — поля `V2RayXHTTPOptions`.

Синтаксис: [XHTTP](../../usage/transports/xhttp.md); настройки Xray (`xhttpSettings`, `extra`
ссылок) переводит модуль [`subscriptions`](subscriptions.md) (`src/xhttp.rs`).

## Зависимости

`ours-transport-api` (`quic`), `ours-proto` (`h2`, `http1`), `ours-tls-options` (опции TLS второго плеча, `block::lowered`), `ours-h2`, `ours-bufpool`, `ours-api`, `ours-codec`,
`http`, `bytes`, `rand_core` + `getrandom`, `tokio`.

## Устройство

- `src/lib.rs` — `Config` (скалярные пределы), `MuxConfig` (`xmux`: как потоки делят
  соединения), `KIND`; `mode: auto` клиента решается здесь по `Setup::reality`: `stream-one` под
  REALITY, иначе `packet-up`.
- `src/client.rs` — клиент: загрузка и выгрузка, аренда соединений (`Lease`), `Uploader`.
- `src/server.rs` — сервер: сборка одного потока из двух концов.
- `src/split.rs` — `Split<E>`: соединение из конца чтения и конца записи без промежуточной задачи
  и канала; каждый конец отдаёт relay свои буферы прямо по мере того, как HTTP-слой их берёт и
  отдаёт. Реализует `Splice`.
- `src/http1.rs` — тела HTTP/1.1; длины и строки chunk ограничены независимо.

## Тесты

`modules/transports/xhttp/tests/transport.rs` (с `tokio` `test-util`, `ours-relay`); юнит-тесты в
`client.rs`, `server.rs`, `http1.rs`.
