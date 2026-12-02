[English](../../../architecture/libs/sniff.md) | Русский

# ours-sniff

`libs/sniff` — протокол соединения и домен, для которого оно, по первым байтам.

## Почему повторяет sing-box вместе с особенностями

Каждый сниффер повторяет sing-box 1.14.4 (`common/sniff`): правила, написанные для sing-box,
сравнивают то, что он сообщает. Снифферы заполняют `Sniffed` так же, как sing-box заполняет
метаданные соединения: один может записать поле и всё равно вернуть ошибку (QUIC, когда
ClientHello растянулся на несколько пакетов).

## API

- `Sniffer` — `Tls`, `Http`, `StreamDns`, `BitTorrent`, `Ssh`, `Rdp`, `Dns`, `Quic`, `Stun`,
  `Utp`, `UdpTracker`, `Dtls`, `Ntp`.
- `STREAM_DEFAULT`, `PACKET_DEFAULT` — наборы по умолчанию; `AVAILABLE` — имена в этой сборке.
- `by_names` — снифферы потока и пакетов, названные действием `sniff`, как в sing-box: `dns` —
  `StreamDns` и `Dns` (TCP и UDP), `quic` — только `Quic`.
- `skip(port)` — server-first протоколы на их обычных портах: клиент молчит, нюхать нечего.
- `stream(data, sniffers, &mut Sniffed)` — пробует снифферы по порядку на всём, что поток
  прислал; первый узнавший заканчивает поиск. `Error` различает «нужно больше данных» и «не
  это».
- `packet(packet, sniffers, &mut PacketState, &mut Sniffed)` — то же для пакета потока UDP.

Модули: `tls.rs` (record layer и `clientHelloMsg` Go), `http.rs` (`http.ReadRequest`),
`dns.rs` (проверки структуры miekg/dns, данные записей пропускаются по длине), `quic.rs`
(Initial: ключи из DCID, CRYPTO-кадры, сборка из нескольких пакетов), `ja3.rs` (парсер
ClientHello `common/ja3` — сохранён как есть), `simple.rs` (SSH, RDP, BitTorrent, STUN, DTLS,
NTP — по фиксированному заголовку).

## Features

`default = ["all"]`; `all` — все: `tls`, `http`, `dns`, `bittorrent`, `ssh`, `rdp`, `quic`,
`stun`, `dtls`, `ntp`. `quic` требует `ring` (расшифровка Initial) и `dns`. Бинарник включает
их фичами `sniff` (все) или `sniff-<имя>` по одной.

## Кто использует

`ours-mod-dispatch` (действие `sniff`), `ours-mod-router`, бинарник и инструмент `allocs`.

## Тесты

Юнит-тесты в `src/`; `libs/sniff/tests/sing_box.rs` — собственные тесты снифферов sing-box:
пакеты и ожидания скопированы из `common/sniff/*_test.go` 1.14.4. Цели фаззинга `stream` и
`packet` — в `fuzz/`.
