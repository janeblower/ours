[English](../../../architecture/modules/anytls.md) | Русский

# `anytls`

AnyTLS (sing-box `protocol/anytls` над `sing-anytls` 0.0.11): TLS, SHA-256 пароля и паддинг,
затем сессия кадрированных потоков. Каждый поток начинается с назначения; UDP — UDP-over-TCP v2
внутри потока.

| | |
|---|---|
| Крейт | `ours-mod-anytls`, `modules/protocols/anytls` |
| Features бинарника | `anytls-inbound`, `anytls-outbound` (`anytls` включает обе) (включает `tls`) |
| Features крейта | нет |

## `requires`

`dial`, `tls` — диалер даёт фабрика, которую публикует `dial` (`ours_config::dial`); крейт
берёт клиенты и серверы TLS у фабрики, которую публикует `tls` (`ours_tls_options::Tls`).

## `provides`

- `Provide::Blocks`: inbound — `tls`; outbound — `tls`, `dial`.
- `Provide::Inbound`/`Provide::Outbound { key: "anytls" }`, схемы `inbounds.anytls`,
  `outbounds.anytls`.

Синтаксис: [`anytls`](../../usage/protocols/anytls.md).

## Зависимости

`ours-tls-options`, `ours-uot`, `ours-net-sys`, `ours-api`, `ours-codec`, `sha2`, `md-5`,
`rand_core` + `getrandom`, `bytes`, `arc-swap`.

## Устройство

- `src/session.rs` — сессия (`sing-anytls/session`): кадры «команда, id потока, длина» (`ours_wire::anytls`); первые
  пакеты клиента режутся и дополняются по схеме.
- `src/padding.rs` — схема паддинга: размеры TLS-записей для первых пакетов сессии.
- `src/outbound.rs` — клиент держит сессии, чей поток закончился, и отдаёт следующему
  соединению самую новую: одна сессия несёт один поток за раз (`Pool`).
- `src/inbound.rs` — сервер принимает любое число потоков в сессии.
- `src/options.rs`.

## Reload

Пользователи — `ArcSwap`, `hot_changed`; декодер `ours_config::listener_with_users` выносит
`users` из холодной формы блока, поэтому их смена не пересобирает inbound (как у
[`http`](http.md#reload)).

## Ограничения

`tcp.fast_open` в `dial` outbound'а, `detour` и `netns` inbound'а отклоняются.

## Тесты

`modules/protocols/anytls/tests/anytls.rs` — TCP и UDP через TLS, переиспользование сессий,
неверный пароль; юнит-тесты в `padding.rs`.
