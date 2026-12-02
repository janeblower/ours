[English](../../../architecture/crates/quic.md) | Русский

# ours-quic

`crates/quic` — QUIC-эндпоинты прокси-протоколов hysteria, hysteria2 и tuic: UDP-сокет, на
котором идёт соединение (через диалер прокси и под обфускацией протокола), и listener, на
котором принимает inbound.

## Состав

- корень крейта называет то, что протоколы берут из quinn: `Connection`, `SendStream`,
  `RecvStream`, `Endpoint`, конфигурации клиента, сервера, эндпоинта и транспорта, `VarInt`,
  `IdleTimeout`, `ZeroRttAccepted`, ошибки (`SendDatagramError`, `ConnectionError`, `WriteError`, `ReadError`, `ReadToEndError`, `TransportErrorCode`) и `congestion` (`CubicConfig`,
  `BbrConfig`, `NewRenoConfig`). Это сами типы quinn: кроме этого крейта и `ours-quinn-ext`, от quinn
  (форка workspace) никто не зависит (`tests/layers.py`).
- `endpoint` — `dial(dialer, metadata, obfs)` → `Dialed`: собственный UDP-сокет диалера или
  пакетный поток его `detour`; `connect`, `connect_early` (0-RTT); `listen(udp, config,
  obfs)`; `client_config`/`server_config`/`transport` (rustls + quinn); `server_name`;
  `parse_ports` (`server_ports` Hysteria: порт или `first:last`); `hopping` — смена порта
  сервера каждые `interval`…`interval_max` (`hysteria.NewHopConn`).
- `tls` — контракт TLS для QUIC (`QuicTls`: `client`, `client_chrome`, `server` из опций блока
  `tls`) и его сервис `Factory` (`Factory::of(services)`), который публикует модуль `tls` с фичей
  `quic`; конфигурации возвращаются непрозрачными — `ClientTls` (hello rustls или Chrome, имя, по
  которому подключается quinn, `config(transport)`) и `ServerTls` (`without_early_data`,
  `config(transport)`), поэтому ни один модуль не называет rustls или `ours-mod-tls` ради QUIC.
- `socket::Tunnel` — UDP-сокет для quinn поверх пакетного потока другого исходящего; `socket`
  называет и то, что такой сокет реализует (`AsyncUdpSocket`, `UdpPoller`, `RecvMeta`, `Transmit`,
  `Runtime`, `TokioRuntime`), — для собственного сокета DNS.
- `server` — что разделяют QUIC-inbound'ы: `Listen` (опции, `bind`) и `Running` — UDP-сокеты
  шардов, передаваемые через reload. Соединение обслуживает наименее загруженный шард, а не тот,
  на чей сокет его выбросил хеш reuseport: quinn ведёт соединение там, где его приняли, поэтому
  inbound отдаёт `ours_runtime::balance::spawn` всю задачу соединения, начиная с `accept`; на шарде
  сокета остаётся только чтение датаграмм. См. [Runtime](../kernel/runtime.md#балансировщик).
- `stream` — поток для релея: читается кусками, которые держит quinn, пишется буферами релея
  (`WriteForm::Owned`: заполненный хотя бы наполовину буфер отдаётся quinn без копии и
  живёт до подтверждения), `counted` — поток, учтённый в `Load` своего соединения у клиента.

## Почему в `crates/`

Дозвон идёт через `ours_api::udp::UdpDialer`, который реализует `ours-mod-dial`, а код общий для трёх QUIC-протоколов и — ради TLS и типов — для `tls`, `transport`, `dns` и `xhttp`. QUIC-части,
не знающие о прокси, — в [`ours-quinn-ext`](../libs/quinn-ext.md).

## Кто использует

`ours-mod-hysteria`, `ours-mod-hysteria2`, `ours-mod-tuic`; `tls` — `ours-mod-tls` (фича `quic`,
реализация), `ours-mod-transport` (`quic`), `ours-mod-dns` (`quic`, `h3`); типы — также `ours-transport-api`
(`quic`), `ours-mod-transport-xhttp`.

## Особенности

Зависит от `quinn`, `quinn-proto`, `rustls`, `ring`, `rand_core` + `getrandom`, `bytes`, `tokio`, `ours-api`,
`ours-config`, `ours-runtime`, `ours-bufpool`, `ours-codec`, `ours-net-sys`, `ours-quinn-ext`, `ours-tls13`,
`ours-tls-options` (опции, которые берёт `QuicTls`).

## Тесты

Своих нет; проверяется тестами трёх модулей и `tests/interop/protocols_singbox.py`.
