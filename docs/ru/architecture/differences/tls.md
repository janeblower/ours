[English](../../../architecture/differences/tls.md) | Русский

# TLS

У нас: `modules/system/tls` (rustls для обычного TLS, собственный `libs/tls13` для uTLS и
REALITY), опции — `crates/tls-options/src/lib.rs`. Эталон: `option/tls.go`, `common/tls` sing-box
v1.14.4.

## Поля

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `acme` (вход) | **нет**: поля нет, ошибка `unknown field` | `crates/tls-options/src/lib.rs` | не доделано: сертификаты на роутере без внешнего certbot |
| `certificate_provider` (вход) и секция `certificate_providers` | **нет** | там же; секции нет в `crates/native-config/src/entity.rs` (`TOP_LEVEL`) | не доделано: вместе с `acme`; провайдеры `tailscale` и Cloudflare Origin CA — редко нужно |
| `ech` у входа и выхода | **нет**: ``tls.ech: not implemented yet`` | `modules/system/tls/src/server.rs`, `client.rs` (`reject_unimplemented`) | не доделано |
| `spoof: {sni, method}` у выхода | **нет** | `modules/system/tls/src/client.rs` (`reject_unimplemented`) | не доделано: вместе с `tls_spoof` маршрута (см. [routing.md](routing.md)) |
| `engine: apple`, `engine: windows` | **нет** | `modules/system/tls/src/client.rs` | платформа |
| `min_version` ниже 1.2 | **нет**: ``min_version: TLS before 1.2 is not supported`` | `modules/system/tls/src/lib.rs` (`versions`) | мусор: TLS 1.0/1.1 устарели (RFC 8996) |
| `cipher_suites` | **частично**: выбирает только среди TLS 1.2-наборов rustls; неизвестные rustls наборы пропускаются с предупреждением | `modules/system/tls/src/lib.rs` (`provider`) | мусор: наборы без поддержки в rustls (CBC, 3DES) |
| `curve_preferences: P521` | **нет** | там же | редко нужно |
| `client_certificate_sha256` у входа | **нет** | `crates/tls-options/src/lib.rs` | не доделано (sing-box 1.15) |
| `utls.fingerprint` `360`, `android` | **нет**: отпечатки только TLS 1.2 | `libs/tls13/src/presets.rs` | мусор: у нас TLS 1.3-only стек uTLS |
| REALITY-клиент: `X25519MLKEM768` в ClientHello | **иначе**: остаётся (sing-box его вырезает) | `libs/tls13/src/handshake.rs` | — (иначе сервер Xray не примет) |
| `utls.fingerprint: randomized` | **иначе**: одна из реальных версий Chrome (133 или 131), выбранная раз на процесс; в sing-box — генератор uTLS со случайным составом шифров и расширений, тоже раз на процесс | `libs/tls13/src/presets.rs` | — (случайный состав отличает клиента от любого браузера) |
| uTLS после ClientHello: TLS 1.2 | **нет**: сервер с TLS 1.2 получает `protocol_version`; ограничения перечислены в `docs/usage/blocks/tls.md` | `libs/tls13/src/handshake.rs` | — |
| uTLS: возобновление по тикетам сервера (PSK с (EC)DHE) | **сверх эталона**: как у браузера; sing-box тикеты не хранит, и каждое соединение — полное рукопожатие. Не у `firefox` (его hello в uTLS не предлагает режимов PSK), REALITY и ShadowTLS v3 | `libs/tls13/src/handshake.rs`, `session.rs`, `conn.rs` | — |
| `utls.fingerprint: firefox` | **иначе**: Firefox 148 с `X25519MLKEM768`, как в uTLS Xray, а не Firefox 120 metacubex/utls | `libs/tls13/src/presets.rs` | — (сервер REALITY Xray отвергает ClientHello без гибрида) |
| REALITY-сервер: посетитель, пропущенный к `dest` | **иначе**: до 256 одновременно на вход отдельными задачами, сверх того — внутри рукопожатия, под его сроком и `max_handshakes`; отпускается после 5 минут без байта в обе стороны и при остановке входа или замене его перезагрузкой (у Xray этих пределов нет) | `libs/tls13/src/server.rs` | — (неограниченные задачи от чужих) |

Сверх эталона: `verify_names`, `certificate_sha256` у выхода (из Xray `verifyPeerCertByName`,
`pinnedPeerCertSha256`) и подпись REALITY ML-DSA-65
(`mldsa65_seed` у входа, `mldsa65_verify` у выхода — Xray `mldsa65Seed`, `mldsa65Verify`).

## Сочетания

| Что | Статус | Где | Оценка |
|---|---|---|---|
| REALITY, uTLS, `fragment`, kTLS поверх QUIC | **нет** (Hysteria, TUIC, DoQ) | `modules/system/tls/src/client.rs`, `server.rs` | — (у эталона REALITY и uTLS поверх QUIC тоже нет) |
| `fragment` без `record_split`: пауза между частями | **иначе**: всегда `fallback_delay` (по умолчанию 500 мс); на Linux эталон ждёт подтверждения части (`TCP_INFO`, `tcpi_unacked`) и спит `fallback_delay`, только если подтверждение пришло быстрее 20 мс, как за прозрачным прокси | `libs/tls13/src/fragment.rs` | редко нужно: одна пауза на рукопожатие |
| REALITY + `spoof`, `verify_names`, `certificate_sha256`, `disable_sni` | **нет** | `modules/system/tls/src/client.rs` | — |
| REALITY-сервер: параметры dial у `handshake` кроме адреса | есть, в блоке `handshake.dial`; имя разрешается через секцию `dns` | `crates/tls-options/src/factory.rs`, `modules/system/tls/src/server.rs` | — |
| kTLS (`ktls: {tx, rx}`; в sing-box `kernel_tx`, `kernel_rx`) | есть под feature `unstable-ktls`; только наборы с поддержкой ядра | `libs/tls13/src/ktls.rs` | — |
