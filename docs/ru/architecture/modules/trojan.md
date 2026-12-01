[English](../../../architecture/modules/trojan.md) | Русский

# `trojan`

Trojan (sing-box `protocol/trojan` и сервис `transport/trojan`): TLS всегда с обеих сторон,
затем SHA-224 пароля в hex, CRLF, команда, назначение, CRLF; дальше — поток или пакеты
(назначение, длина, CRLF, данные) внутри того же TCP-соединения.

| | |
|---|---|
| Крейт | `ours-mod-trojan`, `modules/protocols/trojan` |
| Features бинарника | `trojan-inbound`, `trojan-outbound` (`trojan` включает обе) (включает `tls`) |
| Features крейта | `tls` (один `cfg` в `src/`), `unstable-ktls` — TLS тестов (`ours-mod-tls`, dev-зависимость); `mux` — блок `mux`; `mux-smux`, `mux-yamux`, `mux-h2`, `mux-xray`, `mux-brutal`, `mux-padding` — включают `mux` и гейтят только код крейта (мультиплексоры `ours-mod-mux` включают `mux-*` бинарника); мультиплексированию trojan-go нужна `mux-smux`; бинарник подключает крейт без default features |

## `requires`

`dial`, `tls`, `transport` (и `mux` с feature `mux`) — диалер даёт фабрика, которую
публикует `dial` (`ours_config::dial`), TLS — фабрика, которую публикует `tls` (`ours_tls_options::Tls`);
мультиплексоры — ручки блока `mux` и вариант `smux-server` точки `mux` (`ours_api::mux`); крейт
вызывает `ours-transport-api`.

## `provides`

- `Provide::Blocks`: inbound — `tls`, `transport`, `mux`; outbound — `tls`, `transport`, `mux`,
  `dial` (`mux` — с feature `mux`).
- `Provide::Inbound`/`Provide::Outbound { key: "trojan" }`, схемы `inbounds.trojan`,
  `outbounds.trojan`.

Синтаксис: [`trojan`](../../usage/protocols/trojan.md).

## Зависимости

`ours-tls-options`, `ours-tls13` (тип потока TLS 1.3), `ours-transport-api`, `ours-net-sys`, `ours-bufpool`, `ours-api`,
`ours-codec`, `sha2`, `arc-swap`.

## Устройство

- `src/protocol.rs` — ключ пароля, заголовок запроса, кадрирование адресов для UDP.
- `src/conn.rs` — над чем идёт Trojan и обёртка, которую inbound отдаёт relay: запрос читается
  первым, прочитанное сверх него уходит relay первым; `ServerStream` реализует `Splice`.
- `src/udp.rs` — UDP внутри TCP; запись копится до следующего flush, чтобы пачка пакетов
  заполняла TLS-записи, а не занимала по одной.
- `src/replay.rs` — необязательный фильтр повторов по client random TLS (`common/replay` sing).
  sing-box его для Trojan не использует, поэтому inbound включает его только при сборке через
  `build_inbound_with`.
- `src/mux.rs` — мультиплексирование trojan-go (`transport/trojan/mux.go`): команда `0x7f`,
  сессия smux без keepalive, поток начинается с команды и назначения.
- `src/inbound.rs`, `src/outbound.rs`, `src/options.rs`. Запрос к `sp.mux.sing-box.arpa` — сессия
  sing-mux (`MuxServer::serve` ручки блока `ours_api::mux::Server`), outbound с блоком `mux` —
  `MuxClient::wrap`; команда `0x7f` берёт сервер smux из `Extensions`, без него — «unknown command».

## Reload

Пользователи — `ArcSwap`, `hot_changed` подменяет их; декодер
`ours_config::listener_with_users` выносит `users` из холодной формы блока, поэтому их смена не
пересобирает inbound (как у [`http`](http.md#reload)). `validate_hot` проверяет новый список:
неверный отклоняет reload.

## Ограничения

`fallback` и `fallback_for_alpn` (есть в sing-box 1.14), `detour` и `netns` inbound'а
отклоняются.

## Тесты

`modules/protocols/trojan/tests/trojan.rs` — TCP и UDP через TLS, неверный пользователь,
повтор рукопожатия; dev-зависимости включают все транспорты. Юнит-тесты в `protocol.rs`,
`udp.rs`, `replay.rs`.
