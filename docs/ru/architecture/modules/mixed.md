[English](../../../architecture/modules/mixed.md) | Русский

# `mixed`

Inbound HTTP-прокси и SOCKS4/4a/5 на одном порту, как `protocol/mixed` sing-box 1.14.4.
Протокол определяется по первому байту соединения: `4`/`5` — SOCKS, остальное — HTTP.

| | |
|---|---|
| Крейт | `ours-mod-mixed`, `modules/protocols/mixed` |
| Feature бинарника | `mixed` |
| Features крейта | нет |

## `requires`

`dial`, `tls` (блок `tls` у HTTP-стороны). Модули `http` и `socks` не нужны: inbound собран из HTTP- и
SOCKS-серверов `ours-proto`, поверх которых построены и эти модули.

## `provides`

`Provide::Blocks { section: "inbounds", key: "mixed", blocks: ["tls"] }`,
`Provide::Inbound { key: "mixed" }` (декодер `ours_config::listener_with_users`), схема
`inbounds.mixed`. Опции — `ours_proto::http::options::HTTPMixedInboundOptions`.

Синтаксис: [`mixed`](../../usage/protocols/mixed.md).

## Зависимости

`ours-proto` (`http-server`, `socks-server`), `ours-tls-options`, `ours-api`, `ours-codec`, `ours-config`.

## Устройство

`src/lib.rs` — `build`: inbound строит `ours_proto::http::build_mixed` и передаёт ему TLS-сервер блока
`tls` (как его делает модуль `http`) и реализацию трейта `ours_proto::http::Socks`. HTTP-сервер читает
первый байт и отдаёт SOCKS-соединение вместе с прочитанными байтами в
`ours_proto::socks::Accepted::serve`: дальше всё как у inbound `socks` (CONNECT, UDP ASSOCIATE,
UDP-over-TCP). Socket-опции `listen` у обеих сторон одни.

SOCKS обслуживает только голый TCP: SOCKS-соединение внутри TLS отклоняется с ошибкой
«SOCKS over TLS on a mixed inbound is not supported».

## Reload

Пользователи вынесены из холодной формы блока (`listener_with_users`): их смена не пересобирает
inbound. `hot_changed` HTTP-стороны подменяет список и передаёт его SOCKS-стороне
(`Socks::users_changed` → `Accepted::set_users`); новые соединения обеих сторон проверяются по
новому списку.

## Ограничения

- SOCKS поверх TLS не поддерживается (у sing-box работает).
- `detour`, `netns`, `set_system_proxy`, `domain_resolver` inbound'а отклоняются при сборке.

## Тесты

`app/ours/tests/mixed.rs` — SOCKS и HTTP на одном порту с одним списком пользователей.
Сторона HTTP — `modules/protocols/http/tests/inbound.rs`.
