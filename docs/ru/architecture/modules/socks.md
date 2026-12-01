[English](../../../architecture/modules/socks.md) | Русский

# `socks`

SOCKS4, SOCKS4a и SOCKS5: inbound (один TCP-порт, CONNECT и UDP ASSOCIATE) и outbound-клиент по
TCP и UDP, как `protocol/socks` sing-box 1.14.4 над `sing/protocol/socks`. Inbound и форматы на проводе —
`ours_proto::socks` (feature `socks-server` у `ours-proto`), общие с inbound'ом [`mixed`](mixed.md).

| | |
|---|---|
| Крейт | `ours-mod-socks`, `modules/protocols/socks` |
| Features бинарника | `socks-inbound`, `socks-outbound` (`socks` включает обе) |
| Features крейта | нет |

## `requires`

`dial` — outbound соединяется с SOCKS-сервером через `Dialer`.

## `provides`

- `Provide::Blocks { section: "outbounds", key: "socks", blocks: ["dial"] }` — TLS у SOCKS нет.
- `Provide::Inbound`/`Provide::Outbound { key: "socks" }`, схемы `inbounds.socks`,
  `outbounds.socks`.

Синтаксис: [`socks`](../../usage/protocols/socks.md).

## Зависимости

`ours-proto` (`socks-server`), `ours-uot`, `ours-api`, `ours-codec`.

## Устройство

- `src/lib.rs` — `MODULE`; inbound — `ours_proto::socks::build`.
- `src/outbound.rs` — клиент всех версий (`ClientConn`).

Сервер и форматы на проводе, в `crates/proto/src/socks/`:

- `inbound.rs` — `SocksInbound`: версия по первому байту, аутентификация, CONNECT,
  UDP ASSOCIATE; `SocksStream` реализует `Splice`. `Accepted` обслуживает SOCKS на соединении,
  которое принял другой inbound и уже прочитал его начало: так работает SOCKS-сторона
  [`mixed`](mixed.md).
- `associate.rs` — кадры UDP ASSOCIATE и соединение, по которому ходят датаграммы сессии
  (`Associate`, `RoutedAssociate`).
- `socks4.rs`, `socks5.rs` — чтение и запись как у sing-box, включая коды ответов.
- `wire.rs` — чтение сообщения по мере прихода байт (`Reader`, `Wire`); сам адрес SOCKS5 —
  `ours_api::Destination` в варианте `SOCKS5` из `ours-wire`, хост SOCKS4a — его
  `text::host`.
- `options.rs` — `SocksInboundOptions`.

## Reload

Пользователи — `ArcSwap<Users>`, `hot_changed` подменяет их. Декодер
`ours_config::listener_with_users` выносит `users` из холодной формы блока, поэтому их смена не
пересобирает inbound (как у [`http`](http.md#reload)).

## Ограничения

`detour`, `netns` и `domain_resolver` inbound'а отклоняются при сборке.

## Тесты

`modules/protocols/socks/tests/`: `socks.rs` (все версии, CONNECT и ASSOCIATE, наш outbound
против серверов и записывающего мока), `associate_isolation.rs`, `detour.rs`; юнит-тесты в
`socks4.rs`, `socks5.rs`, `associate.rs`. Смена пользователей без пересборки —
`app/ours/tests/users.rs`.
