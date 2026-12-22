[English](../../../architecture/modules/mux.md) | Русский

# `mux`

Мультиплексирование sing-mux: много потоков поверх одного соединения, открытого outbound'ом.
Три протокола: smux и yamux (кадрирование их Go-библиотек) и h2mux (HTTP/2, каждый поток —
`CONNECT`). Сверху у всех одинаковый протокол sing-mux: запрос сессии, затем запрос и ответ на поток.
Плюс клиент mux.cool Xray (кадры сессий поверх соединения к `v1.mux.cool`).

| | |
|---|---|
| Крейт | `ours-mod-mux`, `modules/protocols/mux` |
| Feature бинарника | `mux-smux`, `mux-yamux`, `mux-h2`, `mux-xray`, `mux-brutal`, `mux-padding` (каждая = `ours-mod-mux` со своей feature, которую включает только бинарник, + одноимённая feature у `vless`, `trojan`, `shadowsocks`, гейтящая их собственный код); `mux` включает все шесть |
| Features крейта | `smux`, `yamux`, `h2mux` (единственная тянет `ours-h2`), `cool` (клиент mux.cool), `brutal`, `padding`; все в `default`; потребители подключают крейт без default features |

## `requires`

Ничего: модуль открывает блок и точку. Требуют его `vless`, `trojan` и `shadowsocks` (с любой
feature `mux-*`), которые берут мультиплексоры через контракт (`ours_api::mux`), не называя крейт.

## `provides`

- `Provide::Point("mux")` — блок `mux` сущностей.
- `Provide::Block { block: "mux", key: "h2mux" | "smux" | "yamux" }` — блок outbound'а называет
  протокол ключом (`OutboundConfig`).
- `Provide::Block { block: "mux", key: "xray" }` — mux.cool Xray у outbound'а (`xray::XrayConfig`),
  только VLESS.
- `Provide::Block { block: "mux", key: "inbound" }` — блок inbound'а (`InboundConfig`): сервер
  принимает тот протокол, на котором говорит клиент.
- `Provide::Extension { point: "mux", key: "smux-server", value: &Sessions }` — сервер smux
  trojan-go (`ours_api::mux::Sessions`), в любой сборке; без feature `smux` сервера в нём нет, и
  trojan отвечает «unknown command».

Значение блоков — ручка контракта, каноническая форма — разобранные опции: у outbound'а
`ours_api::mux::Client` (`MuxClient`: `cool`, `wrap`; пределы, `padding` и `brutal` проверяются при
сборке outbound'а), у inbound'а `ours_api::mux::Server` (`MuxServer` или ошибка, которой inbound
отвечает при сборке, например «multiplex: padding is not built in»).

Синтаксис: [блок `mux`](../../usage/blocks/mux.md).

## Зависимости

`ours-h2` (h2mux), `ours-api`, `ours-bufpool`, `ours-net-sys` (TCP Brutal), `ours-codec`,
`ours-json`, `bytes`, `rand_core` + `getrandom`, `tokio`.

## Устройство

- `src/config.rs` — `MODULE`, `OutboundConfig`, `InboundConfig`, `Brutal`, ручки блока.
- `src/client.rs` — клиент (sing-mux `client.go`): сессия открывается, когда поток впервые её
  требует; потоки держатся с запасом до предела; простаивающие сессии закрываются. Диалер —
  outbound целиком, у него просят всё мультиплексированное соединение, а не поток. С Brutal
  клиент держит одну сессию и сразу после её открытия проводит обмен скоростями.
- `src/brutal.rs` — TCP Brutal (sing-mux `brutal.go`): поток к `_BrutalBwExchange`, скорость
  приёма каждой стороны, `TCP_CONGESTION brutal` и `TCP_BRUTAL_PARAMS` на сокете (нужен модуль
  ядра tcp-brutal). Сокет клиента — дубликат первого TCP-сокета, открытого диалом сессии
  (`ours_api::stream::capture_socket`); сокет сервера даёт inbound.
- `src/outbound.rs` — обёртка outbound'а протокола: соединения сессий — его `connect_stream` к
  `sp.mux.sing-box.arpa:444`.
- `src/server.rs` — сервер: принимает потоки соединения, читает их запрос и отдаёт роутеру
  (`ours_api::mux::Route`) как обычные соединения; поток к `_BrutalBwExchange` — обмен Brutal;
  `MuxServer` для `ServerConfig` и сервер smux trojan-go (`Sessions`).
- `src/packet.rs` — UDP поверх потока sing-mux: длина и пакет, с `packet_addr` ещё адрес.
- `cool` — кадры mux.cool (`Destination` поверх `ours_wire::cool`), реэкспорт `ours_proto::cool`;
  одна сессия `v2ray-plugin` — у самого плагина (`shadowsocks`, `src/plugin/cool.rs`).
- `src/xray.rs` — клиент mux.cool Xray (`common/mux/client.go`): соединение берёт сессии, пока
  открытых меньше `concurrency` и всего было меньше 128; пустое закрывается через 16 с; UDP-пакет
  больше 8 КиБ отбрасывается (Xray рвёт на нём всё соединение).
- `src/session.rs` — сессия любого протокола и адаптеры, добавляющие запрос/ответ потока.
- `src/protocol.rs` — запрос потока с `Destination`, чтение и запись запросов и ответов
  `protocol.go`, `client_conn.go`, `server_conn.go`; байты — `ours_wire::sing_mux`.
- `src/smux.rs` — smux v1: 8-байтовый заголовок (`ours_wire::smux`), без window update; приём останавливается, пока
  непрочитанного больше `max_receive_buffer`.
- `src/yamux.rs` — yamux: 12-байтовый заголовок (`ours_wire::yamux`), окно 256 КиБ на направление, `WINDOW_UPDATE`.
- `src/h2mux.rs` — h2mux поверх `ours-h2`.
- `src/padding.rs` — паддинг sing-mux: первые 16 записей и чтений с заголовком длины и 256–767
  случайными байтами.

## Тесты

`modules/protocols/mux/tests/interop.rs` — клиент и сервер крейта на одном соединении, все
протоколы, keepalive, много потоков, пул клиента; юнит-тесты почти во всех файлах `src/`.
С эталонами — `tests/interop/protocols_singbox.py` (trojan, shadowsocks, Brutal) и
`tests/interop/vless_xray_mux.py` (mux.cool с Xray).

Фаззинг — `fuzz/`, отдельный cargo-fuzz проект, как у `libs/h2/fuzz`: `cool` (кадры Mux.Cool и
адрес), `request` (запрос потока sing-mux, читаемый с потока), `smux` и `yamux` (серверная сессия на
враждебном вводе, все потоки читаются до конца). Запуск — `cargo +nightly fuzz run <цель>` из
`modules/protocols/mux`. Сами кодеки кадров и запросов фаззятся в `libs/wire/fuzz`.
