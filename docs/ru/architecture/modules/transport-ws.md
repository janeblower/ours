[English](../../../architecture/modules/transport-ws.md) | Русский

# `transport-ws`

WebSocket (RFC 6455) поверх соединения, открытого вызывающим: порт `transport/v2raywebsocket`
sing-box на интерфейс [`transport`](transport.md). Тот же handshake, то же размещение ранних
данных, только бинарные кадры, расширения не согласуются (permessage-deflate никогда).

| | |
|---|---|
| Крейт | `ours-mod-transport-ws`, `modules/transports/ws` |
| Feature бинарника | `transport-ws` |
| Features крейта | нет |

## `requires`

`transport` — расширяет его точку и реализует его трейты (крейт зависит от контракта `ours-transport-api`, а не от модуля).

## `provides`

- `Provide::Block { block: "transport", key: "ws" }` — декодер `ours_transport_api::variant::decode`
  с `KIND` этого модуля.
- `Provide::Schema { name: "transport.ws" }` — поля `V2RayWebsocketOptions`.

Синтаксис: [WebSocket](../../usage/transports/ws.md).

## Зависимости

`ours-transport-api`, `ours-proto` (`http1`), `ours-api`, `ours-bufpool`, `ours-codec`, `base64`, `sha1`, `rand_core` + `getrandom`, `tokio`.

## Устройство

- `src/lib.rs` — `Client`/`Server`. Клиент шлёт `GET <path>` с `Host` из заголовка или имени
  сервера, `Upgrade`, `Connection`, `Sec-WebSocket-Version: 13`, случайным ключом и проверяет
  `Sec-WebSocket-Accept`.
- `src/handshake.rs` — запрос upgrade, ответ `101` и проверки обеих сторон (как
  `github.com/sagernet/ws`); оба заголовка читает `ours_proto::http1` (не больше 64 КиБ).
- `src/frame.rs` — заголовок 2–14 байт, маска, тело close; те же правила, что `ws/check.go`
  (резервные опкоды, контрольные кадры ≤ 125 байт, RSV = 0, маскирование только от клиента) —
  чтобы испорченный пир падал с одной ясной ошибкой. Ветки ошибок помечены
  `std::hint::cold_path`.
- `src/conn.rs` — соединение как байтовый поток (`WebsocketConn`): чтение отдаёт полезную
  нагрузку бинарных и continuation-кадров, текстовые пропускает, контрольные отвечает на месте;
  запись — один бинарный кадр на непустую запись, без фрагментации; close пира: `Ok(0)` для
  нормального кода, иначе ошибка (`wrapWsError`).
- `src/options.rs` — блок `transport.ws` и то, что из него следует (путь, заголовки, ранние данные).

## Тесты

`modules/transports/ws/tests/ws.rs` (обе стороны на TCP, ранние данные на границе, отказ по
пути), `tests/regressions.rs`; юнит-тесты во всех файлах `src/`.
