[English](../../../architecture/modules/tuic.md) | Русский

# `tuic`

TUIC v5 (sing-box `protocol/tuic` над `sing-quic/tuic`): QUIC-соединение, которое клиент
аутентифицирует keying material, экспортированным из TLS-сессии; затем поток на TCP-соединение,
а UDP — QUIC-датаграммами (`native`) или однонаправленным потоком на пакет (`quic`).

| | |
|---|---|
| Крейт | `ours-mod-tuic`, `modules/protocols/tuic` |
| Features бинарника | `tuic-inbound`, `tuic-outbound` (`tuic` включает обе) (включает `tls` и `ours-mod-tls/quic`) |
| Features крейта | нет |

## `requires`

`dial`, `tls` — как у [`hysteria`](hysteria.md): сокет через `Dialer`, TLS QUIC из блока `tls`.

## `provides`

- `Provide::Blocks`: inbound — `tls`; outbound — `tls`, `dial`.
- `Provide::Inbound`/`Provide::Outbound { key: "tuic" }`, схемы `inbounds.tuic`, `outbounds.tuic`.

Синтаксис: [`tuic`](../../usage/protocols/tuic.md).

## Зависимости

`ours-quic`, `ours-quinn-ext`, `ours-uot`, `ours-tls-options`, `ours-bufpool`, `ours-api`,
`ours-codec`, `bytes`, `arc-swap`.

## Устройство

- `src/protocol.rs` — команды, адреса, UDP-сообщения и сборка фрагментов.
- `src/udp.rs` — UDP relay: flow — сессия соединения, пакет — датаграмма или свой поток.
- `src/outbound.rs` — по `ours_quic::CONNECTIONS_PER_THREAD` QUIC-соединений на поток рантайма;
  новый поток берёт то, где меньше открытых потоков (`ours_quic::Load`); при потере — новое.
- `src/inbound.rs` — держит потоки и пакеты соединения, пока клиент не аутентифицировался, и
  закрывает соединение, которое не успело.
- `src/options.rs`.

## Reload

Пользователи — `ArcSwap`, `hot_changed`; декодер `ours_config::listener_with_users` выносит
`users` из холодной формы блока, поэтому их смена не пересобирает inbound (как у
[`http`](http.md#reload)). `validate_hot` проверяет новый список: неверный отклоняет reload.

## Тесты

`modules/protocols/tuic/tests/tuic.rs` — TCP и UDP во всех режимах relay, неверный пароль;
юнит-тесты в `protocol.rs`.
