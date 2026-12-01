[English](../../../architecture/modules/http.md) | Русский

# `http`

Inbound HTTP/1.x-прокси (`CONNECT` и forward-запросы, Basic-аутентификация, опционально TLS) и
outbound HTTP/1.1 `CONNECT`-клиент через вышестоящий прокси (`path`, `headers`, `tls`, Basic).
Сервер inbound'а — `ours_proto::http` (feature `http-server` у `ours-proto`), общий с inbound'ом
[`mixed`](mixed.md); модуль строит его с TLS-сервером своего блока `tls`.

| | |
|---|---|
| Крейт | `ours-mod-http`, `modules/protocols/http` |
| Features бинарника | `http-inbound`, `http-outbound` (`http` включает обе) |
| Features крейта | `tls`, `unstable-ktls` — только TLS тестов (`ours-mod-tls`, dev-зависимость); бинарник подключает крейт без них |

## `requires`

`dial` (outbound и диалеры) и `tls` (блок `tls`; серверы и клиенты — фабрика
`ours_tls_options::Tls`).

## `provides`

`Blocks` (`inbounds.http`: `tls`; `outbounds.http`: `tls`, `dial`), `Inbound`/`Outbound` с ключом
`http`, схемы `inbounds.http`, `outbounds.http`. Опции inbound'а —
`ours_proto::http::options::HTTPMixedInboundOptions`, общие с `mixed`.

Синтаксис: [`http`](../../usage/protocols/http.md).

## Зависимости

`ours-proto` (`http-server`), `ours-tls-options`, `ours-api`, `ours-codec`.

## Устройство

- `src/lib.rs` — `MODULE`, `build_inbound` и `tls`: TLS-сервер блока `tls`
  (`ours_api::tls::TlsServer`); объект `tls` включает TLS независимо от `enabled`, как у эталона
  (`ours_proto::http::enabled`).
- `src/outbound.rs` — `CONNECT`-клиент; HTTP/2-only прокси явно не поддерживается, UDP — нет.

Сервер, в `crates/proto/src/http/`:

- `inbound.rs` — `HttpInbound`, `build`, `build_mixed(.., socks)`; TCP-only. TLS приходит как
  `Arc<dyn TlsServer>` от модуля, который строит inbound.
- `server.rs` — `Server::serve`: для `mixed` первый байт `4`/`5` отдаёт соединение трейту
  `Socks` (его реализует `ours-mod-mixed`); иначе HTTP. Решение точное: `4` и `5` не начинают
  HTTP-метод.
- `head.rs` — чтение заголовка запроса как `net/http.readRequest`, предел `MAX_HEADER_BYTES`.
- `destination.rs` — куда идёт запрос (`CONNECT` и forward).
- `forward.rs` — forward-запросы: переписывание заголовка как `Request.Write` Go (origin-form,
  `Host`, hop-by-hop, перекадрирование тела), ответ без буферизации тела.
- `tunnel.rs` — `Buffered`: сначала отдаёт байты, прочитанные после заголовка `CONNECT`,
  затем пропускает splice (реализует `Splice`) — после этого соединение снова голый сокет.
- `auth.rs`, `base64.rs`, `response.rs`, `wire.rs` — аутентификация, base64
  (`StdEncoding` Go через крейт `base64`), ответы, общие помощники; outbound берёт отсюда же
  `auth`, `head`, `tunnel` и `wire`.

## Reload

Пользователи — за `ArcSwap<Authenticator>`. Декодер `ours_config::listener_with_users` выносит
`users` из холодной формы блока, поэтому их смена не пересобирает inbound: `hot_changed` подменяет
список (у `mixed` — и SOCKS-стороне через `Socks::users_changed`), новые соединения проверяются по
новому, идущие сохраняют ответ.

## Ограничения

`detour`, `netns`, `set_system_proxy`, `domain_resolver` inbound'а отклоняются при сборке.

## Тесты

`modules/protocols/http/tests/inbound.rs` (`http` и HTTP-сторона `mixed`, клиент HTTP/1.1,
SOCKS-сторона через тестовый `Recording`), `tests/outbound.rs` (через тестовый HTTP-прокси, TCP и
TLS); юнит-тесты в большинстве файлов `crates/proto/src/http/`.
