[English](../../../architecture/modules/hysteria.md) | Русский

# `hysteria`

Hysteria v1 (sing-box `protocol/hysteria` над `sing-quic/hysteria`, версия протокола 3):
QUIC-соединение, первый поток которого несёт hello'ы (аутентификация и скорости), затем поток на
TCP-соединение или UDP-сессию и QUIC-датаграммы для UDP.

| | |
|---|---|
| Крейт | `ours-mod-hysteria`, `modules/protocols/hysteria` |
| Features бинарника | `hysteria-inbound`, `hysteria-outbound` (`hysteria` включает обе) (включает `tls` и `ours-mod-tls/quic`) |
| Features крейта | нет |

## `requires`

`dial`, `tls` — UDP-сокет открывается через `Dialer`; TLS QUIC строится из блока `tls`
через `ours_quic::tls::Factory`, который публикует `tls` (rustls, без uTLS/REALITY/kTLS, корни из
секции `certificate`); строитель входа получает для этого сервисы.

## `provides`

- `Provide::Blocks`: inbound — `tls`; outbound — `tls`, `dial`.
- `Provide::Inbound`/`Provide::Outbound { key: "hysteria" }`, схемы `inbounds.hysteria`,
  `outbounds.hysteria`.

Синтаксис: [`hysteria`](../../usage/protocols/hysteria.md).

## Зависимости

`ours-quic` (QUIC-эндпоинты прокси-протоколов: UDP-сокет, обфускация, port hopping), `ours-quinn-ext`
(чего не хватает quinn: датаграммы, управление перегрузкой), `ours-tls-options`,
`ours-bufpool`, `ours-api`, `ours-codec`, `bytes`, `arc-swap`.

## Устройство

- `src/protocol.rs` — hello'ы управляющего потока, запрос и ответ потока, UDP-сообщение.
- `src/udp.rs` — UDP поверх QUIC-датаграмм: каждый flow — сессия, пронумерованная сервером и
  удерживаемая запросившим её потоком.
- `src/outbound.rs` — одно QUIC-соединение на все потоки и flow; при потере — новое с hello.
- `src/inbound.rs` — QUIC-сервер: обслуживает потоки после hello с известным пользователем.
- `src/options.rs`.

## Reload

Пользователи — `ArcSwap`, `hot_changed`; декодер `ours_config::listener_with_users` выносит
`users` из холодной формы блока, поэтому их смена не пересобирает inbound (как у
[`http`](http.md#reload)).

## Тесты

`modules/protocols/hysteria/tests/hysteria.rs` — TCP и UDP, XPlus, неверный пароль; юнит-тесты
в `protocol.rs`.
