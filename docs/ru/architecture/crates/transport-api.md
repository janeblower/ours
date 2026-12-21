[English](../../../architecture/crates/transport-api.md) | Русский

# ours-transport-api

`crates/transport-api` — контракт между протоколом и транспортом под ним (VLESS, Trojan поверх
WebSocket, HTTP Upgrade, HTTP, gRPC, XHTTP): транспорт превращает одно соединение в байтовый поток
протокола, пряча свои кадры, а протокол пишет и читает байты и ничего о транспорте не знает.
От этого крейта зависят протоколы и модули транспортов, а не от модуля `transport`, которому
остаются только точка и транспорт поверх QUIC
([`transport`](../modules/transport.md)).

| | |
|---|---|
| Крейт | `ours-transport-api`, `crates/transport-api` |
| Features | `quic` — `QuicConnection` и `QuicSession` несут типы `ours-quic` (без неё `QuicConnection` необитаем); единственная тянет `ours-quic` |

## Состав

- `ClientTransport::connect` получает соединение, уже открытое вызывающим, и делает клиентскую
  половину транспорта; `ServerTransport::accept` получает принятое inbound'ом соединение (с уже
  завершённым TLS, если inbound его использует). Транспорт не слушает, не держит listener и не
  делает TLS.
- `Setup` — что фиксирует вызывающий для одного outbound/inbound (TLS, REALITY, имя сервера,
  предел рукопожатия, `Connectors`, через которые транспорт дозванивается сам); `Leg` — другой
  сервер и его опции TLS; `Request` (адрес сервера и ранние данные — первая запись протокола);
  `Connection` — поток и то, что транспорт узнал (адрес пира); `Incoming` — логические потоки
  одного соединения (HTTP/2) и `Driver`, который дренирует кадры, когда отпущен последний
  владелец; `connect_client` — как протокол открывает поток.
- `HANDSHAKE_TIMEOUT` (15 с, `C.TCPTimeout`), `GRPC_MAX_MESSAGE_LEN` (16 МиБ — наш предел, у
  эталона его нет), `forwarded_source` (клиент из `X-Forwarded-For` от доверенного пира — `trusted_proxies`, по умолчанию loopback — справа налево, в отличие от `badhttp.SourceAddress`).
- `variant.rs`: `Kind<T>` — как модуль транспорта строит обе стороны из своих опций;
  `decode(node, &KIND)` — общий декодер блока, кладёт в блоки сущности `Configured`;
  `client(blocks, setup, needs)` / `server(...)` — что вызывает протокол. `Caps::STREAM` — поток
  на соединение протокола; транспорт, который не даёт нужного, отклоняется при сборке.
- `Quic<L>` — транспорт поверх QUIC, вариант `QUIC` (`"quic"`) точки `transport`:
  `dial(services)` даёт `QuicDialer` (набирает HTTP/3 через диалер с опциями TLS, для `Connector`
  исходящего), `listen(listen, transport, services, tls)` — `QuicListener` (`start` с `QuicServe` на
  соединение, `close`). `L` — опции прослушивания входа (`ours_config::options::ListenOptions`):
  контракт их не называет, называют модуль и протокол.
- `options.rs` — `V2Ray*Options` формы sing-box поля `transport`.
- `mock.rs` — `Identity`: транспорт, который ничего не меняет (для тестов протоколов и
  самого интерфейса).

## Зависимости

`ours-api`, `ours-clock`, `ours-codec`, `ours-json`, `ours-runtime` (шард соединения), `ours-tls-options`
(`Leg`), `tokio`; с `quic` — `ours-quic`. Не `ours-config`: сам крейт конфигурацию не читает (с `quic` она приходит через `ours-quic`, который читает)
(`tests/layers.py`, `CONFIG_READERS`).

## Тесты

`tests/identity.rs` — протокол-подобный обмен поверх `Identity` на реальной паре сокетов;
юнит-тесты в `lib.rs`, `variant.rs`.
