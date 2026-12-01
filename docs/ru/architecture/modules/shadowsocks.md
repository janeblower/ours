[English](../../../architecture/modules/shadowsocks.md) | Русский

# `shadowsocks`

Shadowsocks: legacy AEAD и методы 2022 из sing-box 1.14.4, inbound и outbound, TCP и UDP. Для
2022 — одноключевые и многопользовательские серверы.

| | |
|---|---|
| Крейт | `ours-mod-shadowsocks`, `modules/protocols/shadowsocks` |
| Features бинарника | `shadowsocks-inbound`, `shadowsocks-outbound` (`shadowsocks` включает обе) |
| Features крейта | `mux` (блок `mux`), `mux-smux`, `mux-yamux`, `mux-h2`, `mux-xray`, `mux-brutal`, `mux-padding` — включают `mux` и гейтят только код крейта (`ours-mod-mux` включают `mux-*` бинарника), `v2ray-plugin` (плагин `v2ray-plugin`; его сессия mux.cool — своя, `ours-wire/cool`); все по умолчанию |

## `requires`

`dial` — outbound соединяется через `Dialer`; с feature `mux` ещё `mux`; с `v2ray-plugin` ещё
`tls`, `transport`, `transport-ws` — плагин строит свой WebSocket из варианта `ws` блока
`transport`, который берёт из `Extensions`.

## `provides`

- `Provide::Blocks { section: "outbounds", key: "shadowsocks", blocks: ["dial", "mux"] }`,
  `Provide::Blocks { section: "inbounds", key: "shadowsocks", blocks: ["mux"] }` (`mux` — с
  feature `mux`).
- `Provide::Inbound`/`Provide::Outbound { key: "shadowsocks" }`, схемы
  `inbounds.shadowsocks`, `outbounds.shadowsocks`.

Синтаксис: [`shadowsocks`](../../usage/protocols/shadowsocks.md).

## Зависимости

`ours-relay`, `ours-net-sys`, `ours-bufpool`, `ours-api`, `ours-codec`, `ours-uot`;
`ours-wire` (`sing-mux`, feature `mux`); `ours-tls-options`, `ours-transport-api`, `ours-wire` (`cool`)
(feature `v2ray-plugin`); криптография
`aes`, `aes-gcm`, `chacha20poly1305`, `ring`, `blake3`, `hkdf`, `md-5`, `sha1`, `sha2`; `getrandom`.

## Устройство

- `src/method.rs` — метод: шифры, ключевой материал, пароль → ключ (MD5-растяжение для legacy,
  base64 PSK для 2022, `server:user` для многопользовательского).
- `src/crypto.rs` — шифры и вывод ключа (HKDF-SHA1 / BLAKE3), кадрирование: чанк длины и чанк
  данных, nonce считается вверх little-endian.
- `src/stream.rs` — поток: рукопожатие перед первым payload, ответ сервера с его солью и (2022)
  эхом соли клиента; реализует `Splice`.
- `src/udp.rs` — датаграммы: legacy — свежая соль на пакет; 2022 — ключ сессии, заголовок,
  временная метка, паддинг; AES-формы прячут первые 16 байт блочным шифром.
- `src/replay.rs` — защита от повтора солей 2022 (окно 60 с, как у sing-box).
- `src/request.rs` — формы запроса; адрес — `ours_api::Destination` в варианте `SHADOWSOCKS`
  из `ours-wire`, тексты его ошибок — в `src/stream.rs` (`address_error`).
- `src/inbound.rs` — запрос TCP читается до диспетчера, дальше relay; UDP отвечает с того же сокета.
  Запрос к `sp.mux.sing-box.arpa` — сессия sing-mux (с блоком `mux`), к адресам UoT — UDP-flow.
- `src/outbound.rs` — TCP-поток и UDP-flow к серверу; UDP поверх TCP (`udp_over_tcp`) и
  мультиплексирование (`MuxClient::wrap` ручки блока `ours_api::mux::Client`), как в sing-box — не вместе.
- `src/plugin.rs`, `src/plugin/` — SIP003, встроенные как в sing-box (`transport/sip003`): разбор
  `plugin_opts`; `obfs.rs` — simple-obfs (`http`: запрос WebSocket-апгрейда с данными в теле;
  `tls`: данные в session ticket ClientHello, дальше записи application data); `v2ray.rs` —
  WebSocket, TLS по `tls`, одна сессия mux.cool, если не `mux=0`: WebSocket декодируется из блока
  `transport.ws`, собранного из `path` и `host`, декодером, который регистрирует модуль `ws`
  (конфигурация хранит `plugin_opts` как написано), сессия — `cool.rs` (`MuxConnWrapper`
  sing-vmess). Плагин открывает только TCP;
  UDP идёт на сервер напрямую.

## Reload

Пользователи (2022 multi-user) — `ArcSwap`, `hot_changed` подменяет их. Декодер
`ours_config::listener_with_users` выносит `users` из холодной формы блока, поэтому их смена не
пересобирает inbound (как у [`http`](http.md#reload)). `validate_hot` проверяет новый список
(ключи под `method`): неверный отклоняет reload.

## Ограничения

Отклоняются при сборке: плагины, кроме `obfs-local` и `v2ray-plugin` (и его режим `quic`),
`managed`, relay-сервер `destinations`, `detour` и `netns` inbound'а. Потоковые шифры
(`rc4-md5`, `aes-*-ctr`, `aes-*-cfb`, `chacha20-ietf`) не поддерживаются.

## Тесты

`modules/protocols/shadowsocks/tests/`: `loopback.rs` (все методы, TCP и UDP, mux, UoT, обмен
Brutal), `singbox_interop.rs`
(байты, записанные с sing-box, `tests/data/`), `detour.rs`; юнит-тесты почти во всех файлах;
пример `examples/write_bench.rs`. С эталонами — `tests/interop/protocols_singbox.py` (mux, UoT,
плагины против sing-box, сервера `v2ray-plugin` и эмулятора `obfs-server`).
