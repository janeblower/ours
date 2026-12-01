[English](../../../architecture/modules/shadowtls.md) | Русский

# `shadowtls`

ShadowTLS (sing-box `protocol/shadowtls` над `sing-shadowtls`): TLS-рукопожатие с настоящим
сервером, за которым клиент и этот сервер только наблюдают; затем само соединение — голым (v1),
записями application data (v2) или записями с бегущим HMAC (v3).

| | |
|---|---|
| Крейт | `ours-mod-shadowtls`, `modules/protocols/shadowtls` |
| Features бинарника | `shadowtls-inbound`, `shadowtls-outbound` (`shadowtls` включает обе) (включает `tls`) |
| Features крейта | нет |

## `requires`

`dial`, `tls` — диалер даёт фабрика, которую публикует `dial` (`ours_config::dial`), клиент TLS —
фабрика, которую публикует `tls` (`ours_tls_options::Tls`; v3 — `client_sealed`, подписывающий
session ID); рукопожатие идёт через `ours_api::tls::connect_inner`, который возвращает поток под TLS.

## `provides`

- `Provide::Blocks { section: "outbounds", key: "shadowtls", blocks: ["tls", "dial"] }`.
- `Provide::Inbound { key: "shadowtls", decode: inbound::decode }` — свой декодер:
  рукопожатный сервер и `detour` к inbound'у; `Provide::Outbound { key: "shadowtls" }`; схемы.

Синтаксис: [`shadowtls`](../../usage/protocols/shadowtls.md).

## Зависимости

`ours-tls-options`, `ours-net-sys`, `ours-api`, `ours-codec`, `ours-json`, `hmac`, `sha1`,
`sha2`, `rand_core` + `getrandom`.

## Устройство

- `src/outbound.rs` — соединение до сервера ShadowTLS независимо от запрошенного назначения:
  другой outbound использует его как свой `detour`. UDP нет.
- `src/inbound.rs` — рукопожатие клиента проксируется настоящему TLS-серверу, пока клиент не
  докажет себя; затем соединение уходит inbound'у, который назван в его `detour`. Рукопожатный
  сервер выбирается по SNI (`handshake_for_server_name`, `wildcard_sni`: `off`/`authed`/`all`).
- `src/v2.rs` — v2: доказательство хешем того, что сервер прислал в рукопожатии.
- `src/v3.rs` — v3: сервер подписывает и маскирует записи настоящего сервера, после
  рукопожатия каждая запись подписана HMAC по всему отправленному.
- `src/frame.rs` — TLS-записи целиком по их 5-байтовому заголовку.

## Ограничения

`netns` inbound'а отклоняется.

## Тесты

Отдельного каталога `tests/` нет; юнит-тесты в `src/frame.rs`. Dev-зависимости (`shadowsocks`,
`direct`, `router`, `dns`) рассчитаны на цепочку ShadowTLS + Shadowsocks.
