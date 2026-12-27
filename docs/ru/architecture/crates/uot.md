[English](../../../architecture/crates/uot.md) | Русский

# ours-uot

`crates/uot` — UDP-over-TCP v1/v2 (`common/uot` sing): кадрирование пакетов в потоке для
протоколов, которые несут UDP в TCP-соединении к одному из двух «магических» адресов
назначения.

## API

- `MAGIC_V1`, `MAGIC_V2` — магические домены; `version_of(destination)` — какую версию просит
  поток к этому адресу.
- `request(destination)` — запрос v2, который клиент пишет после соединения с магическим
  адресом: пакеты несут свои адреса, `destination` — первый из них.
- `client(stream)` — клиентская сторона; `server(stream, version)` — серверная. Обе дают
  `PacketStream`, `ours_api::stream::Framed` своего `Codec`; `first_destination` — адрес первого
  пакета.

## Кто использует

`ours-mod-socks`, `ours-proto` (`socks-server`), `ours-mod-anytls`, `ours-mod-tuic`, `ours-mod-shadowsocks` (опция
`udp_over_tcp` исходящих и серверная сторона).

## Особенности

Зависит от `ours-api`, `ours-bufpool`, `ours-wire`, `tokio`.

## Тесты

Юнит-тесты в `src/`: кадры побайтно; fuzz-цели в `fuzz/` (`packets`, `roundtrip`); остальное
проверяется тестами модулей, которые его используют.
