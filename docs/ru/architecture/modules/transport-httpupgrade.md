[English](../../../architecture/modules/transport-httpupgrade.md) | Русский

# `transport-httpupgrade`

HTTPUpgrade: проверенный HTTP/1.1 upgrade, после которого — прозрачный туннель. Ранние данные
клиента идут сразу за проверенным ответом `101`.

| | |
|---|---|
| Крейт | `ours-mod-transport-httpupgrade`, `modules/transports/httpupgrade` |
| Feature бинарника | `transport-httpupgrade` |
| Features крейта | нет |

## `requires`

`transport` — расширяет его точку.

## `provides`

- `Provide::Block { block: "transport", key: "httpupgrade" }`.
- `Provide::Schema { name: "transport.httpupgrade" }` — поля `V2RayHTTPUpgradeOptions`.

Синтаксис: [HTTPUpgrade](../../usage/transports/httpupgrade.md).

## Зависимости

`ours-transport-api`, `ours-proto` (`http1` — ограниченный разбор рукопожатия), `ours-api`,
`ours-codec`, `base64`, `sha1`, `http`, `tokio`.

## Устройство

Весь модуль — `src/lib.rs`: `Config`, `Options` (проверенные опции, общие для всех соединений
транспорта), `Client`, `Server`.

## Особенности

После рукопожатия поток — тот же сокет (или kTLS-поток) без обёрток: сервер сохраняет поддержку
splice для TCP и kTLS, поэтому relay над HTTPUpgrade не теряет горячий путь.

## Тесты

`modules/transports/httpupgrade/tests/transport.rs`.
