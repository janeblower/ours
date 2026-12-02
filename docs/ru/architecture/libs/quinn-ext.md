[English](../../../architecture/libs/quinn-ext.md) | Русский

# ours-quinn-ext

`libs/quinn-ext` — то, чего нет в quinn для QUIC-протоколов hysteria, hysteria2 и tuic.

## Модули

- `obfs` — UDP-сокеты для quinn, когда обычный не подходит: датаграммы под обфускацией
  протокола (трейт `Obfs`; `Salamander` — hysteria2, `XPlus` — hysteria) — `ObfsSocket`; и
  смена порта сервера (port hopping) — `Hop`.
- `congestion` — `Switch`/`SwitchFactory`: управление перегрузкой, которое можно переключить на
  фиксированную скорость, когда стороны о ней договорились, — Brutal из Hysteria
  (`hysteria/congestion/brutal.go`); до этого — контроллер quinn. `set_rate` — переключение.
- `h3` — ровно столько HTTP/3 (RFC 9114), сколько нужно Hysteria2, XHTTP и DoH3: управляющий
  поток с настройками (пустыми; как у сервера quic-go; как у клиента quic-go для DoH3) и
  запросы и ответы кадрами HEADERS и DATA. QPACK (RFC 9204) без динамической
  таблицы, которую пир не может использовать, пока эта сторона не разрешила. Huffman — из
  [`ours-h2`](h2.md).
- `stream::BiStream` — двунаправленный поток QUIC в том виде, в каком его берёт relay.
- `varint` — `read`: переменное целое QUIC с потока; кодек — `ours_wire::varint::quic`.

## Кто использует

`ours-quic` (`crates/quic`) и модули `hysteria`, `hysteria2`, `tuic`, `dns` (DoH3) и
`transport-xhttp` (HTTP/3).

## Особенности

Зависимости — `quinn`, `quinn-proto`, `socket2`, `tokio`, `bytes`, `tracing`, `blake2`
(Salamander), `sha2`, `rand_core` + `getrandom`, `ours-atomic64` (скорость Brutal на MIPS), `ours-h2`,
`ours-wire` (varint).

## Тесты

Юнит-тесты в `src/` (obfs, varint, h3, congestion). Совместимость с sing-box —
`tests/interop/protocols_singbox.py` (см. [Проверки](../testing.md)).
